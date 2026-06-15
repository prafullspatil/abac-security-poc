# Architecture & Low-Level Design

- [1. High-level architecture](#1-high-level-architecture)
- [2. Module & package structure](#2-module--package-structure)
- [3. Class diagram (low-level design)](#3-class-diagram-low-level-design)
- [4. Authorization flow (PDP)](#4-authorization-flow-pdp)
- [5. Annotation flow (`@FhirAccess`)](#5-annotation-flow-fhiraccess)
- [6. FHIR interceptor flow (HAPI)](#6-fhir-interceptor-flow-hapi)
- [7. JWT flow](#7-jwt-flow)
- [8. RBAC engine design](#8-rbac-engine-design)
- [9. ABAC engine design](#9-abac-engine-design)
- [10. Multi-tenant flow](#10-multi-tenant-flow)
- [11. Audit logging flow](#11-audit-logging-flow)
- [12. Caching strategy](#12-caching-strategy)
- [13. Auto-configuration design](#13-auto-configuration-design)

---

## 1. High-level architecture

The framework is an authorization middleware modeled on **XACML** roles:

| XACML role | In this library |
|---|---|
| **PEP** — Policy Enforcement Point | `FhirAccessAspect` (AOP for `@FhirAccess`), `HapiFhirAuthorizationInterceptor` |
| **PDP** — Policy Decision Point | `DefaultPolicyDecisionPoint` (+ `AuthorizationService` facade) |
| **PIP** — Policy Information Point | `JwtSubjectResolver`, `FhirResourceResolver`, `TenantResolver` |
| **PAP** — Policy Administration Point | `fhir-security.*` properties (`FhirSecurityProperties`) |

```mermaid
flowchart TB
    subgraph App[Consuming Spring Boot application]
      C[REST controllers / services<br/>@FhirAccess] 
      F[Embedded HAPI RestfulServer]
    end

    subgraph Lib[fhir-security-layer]
      AOP[FhirAccessAspect - PEP]
      HOOK[HapiFhirAuthorizationInterceptor - PEP]
      AS[AuthorizationService]
      PDP[PolicyDecisionPoint]
      RBAC[RbacEngine]
      ABAC[AbacEngine]
      CR[Custom AccessRules]
      SR[SubjectResolver - PIP]
      RR[FhirResourceResolver - PIP]
      TR[TenantResolver - PIP]
      AUD[AuditLogger]
    end

    C --> AOP --> AS
    F --> HOOK --> AS
    AS --> PDP
    PDP --> RBAC & ABAC & CR
    PDP -. reads .-> SR & RR & TR
    PDP --> AUD
    PDP -->|Decision| AS
```

Request lifecycle: Spring Security validates the JWT (resource server) → the PEP builds an
`AuthorizationContext` → the PDP combines RBAC + ABAC + custom rules (deny-overrides, fail-closed) →
permit proceeds (optionally carrying obligations); deny throws → `403 {"status":403,"message":"Access Denied"}`.

## 2. Module & package structure

Single publishable artifact `com.mb:fhir-security-layer` (framework core **and** Spring Boot
auto-configuration in one jar — the convenient "starter" packaging).

```
com.mb.fhir_security_layer
├── annotation        @FhirAccess, @FhirResourceId, @FhirResourceType
├── model             Subject, FhirResource, RequestContext, EnvironmentContext,
│                     AuthorizationContext, Decision, Obligation, AccessDecision,
│                     FhirAction, StandardRoles, StandardPermissions
├── spi               AccessRule, SubjectResolver, FhirResourceResolver, TenantResolver,
│                     PermissionMapper, AuditLogger            (extension points)
├── engine
│   ├── rbac          RbacEngine, PermissionRegistry, DefaultPermissionMapper
│   ├── abac          AbacEngine, AbacRule, SpelAbacRule, ContextRoot, RuleEffect,
│   │                 SameOrganizationRule, AssignedClinicianRule
│   ├── PolicyDecisionPoint, DefaultPolicyDecisionPoint, PolicyCombiningAlgorithm
├── service           AuthorizationService, DefaultAuthorizationService
├── security          JwtSubjectResolver, FhirJwtAuthenticationConverter, JwtClaimMappings,
│                     FhirUserPrincipal, DefaultTenantResolver, NoOpFhirResourceResolver
├── interceptor       FhirAccessAspect, HapiFhirAuthorizationInterceptor
├── audit             AuditEvent, Slf4jAuditLogger, NoOpAuditLogger
├── context           AuthorizationDecisionHolder, TenantContextHolder
├── cache             CacheNames
├── exception         FhirAccessDeniedException, FhirSecurityException
└── autoconfigure     FhirSecurityProperties, FhirSecurityAutoConfiguration,
                      FhirSecurityWebAutoConfiguration, FhirAccessInterceptorAutoConfiguration,
                      FhirAccessCacheAutoConfiguration, FhirAccessDeniedAdvice
```

Auto-configurations are registered in
`META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`.

## 3. Class diagram (low-level design)

```mermaid
classDiagram
    class AuthorizationService { +authorize(ctx) Decision +checkAccess(ctx) Decision +isAllowed(ctx) boolean }
    class PolicyDecisionPoint { <<interface>> +decide(ctx) Decision }
    class DefaultPolicyDecisionPoint
    class RbacEngine { +evaluate(ctx) Decision }
    class AbacEngine { +evaluate(ctx) Decision }
    class AbacRule { <<interface>> +evaluate(ctx) Decision +supports(ctx) boolean }
    class AccessRule { <<interface>> +evaluate(ctx) boolean +supports(ctx) boolean }
    class PermissionRegistry { +effectivePermissions(subject, tenant) Set }
    class SubjectResolver { <<interface>> +resolve(auth) Subject }
    class FhirResourceResolver { <<interface>> +resolve(type,id,ctx) FhirResource }
    class TenantResolver { <<interface>> +resolveTenant(subject,auth) String }
    class AuditLogger { <<interface>> +log(event) }
    class AuthorizationContext { Subject; FhirResource; RequestContext; EnvironmentContext; tenantId }
    class Decision { AccessDecision; reason; decider; obligations }

    AuthorizationService <|.. DefaultAuthorizationService
    DefaultAuthorizationService --> PolicyDecisionPoint
    PolicyDecisionPoint <|.. DefaultPolicyDecisionPoint
    DefaultPolicyDecisionPoint --> RbacEngine
    DefaultPolicyDecisionPoint --> AbacEngine
    DefaultPolicyDecisionPoint --> AccessRule
    DefaultPolicyDecisionPoint --> AuditLogger
    RbacEngine --> PermissionRegistry
    AbacEngine --> AbacRule
    AbacRule <|.. SameOrganizationRule
    AbacRule <|.. AssignedClinicianRule
    AbacRule <|.. SpelAbacRule
    DefaultPolicyDecisionPoint ..> AuthorizationContext
    DefaultPolicyDecisionPoint ..> Decision
```

## 4. Authorization flow (PDP)

```mermaid
flowchart TD
    A[AuthorizationContext] --> B{subject present?}
    B -- no --> D1[DENY: unauthenticated]
    B -- yes --> C{SUPER_ADMIN<br/>and override enabled?}
    C -- yes --> P1[PERMIT + ALERT obligation - audited]
    C -- no --> R[RBAC.evaluate]
    R --> AB[ABAC.evaluate]
    AB --> CU[each supporting custom AccessRule]
    CU --> COMB{combine}
    COMB -->|any DENY| D2[DENY - deny-overrides]
    COMB -->|no DENY and ≥1 PERMIT| P2[PERMIT - merge obligations]
    COMB -->|no DENY and no PERMIT| D3[DENY - default-deny / fail-closed]
    D1 & D2 & D3 & P1 & P2 --> AU[emit AuditEvent]
```

**Combining algorithm:** default `DENY_OVERRIDES` with a default-deny base (fail-closed) — appropriate
for PHI. `PERMIT_OVERRIDES` is available but discouraged. Three-valued `NOT_APPLICABLE` ensures a rule
that does not apply never blocks an unrelated request.

## 5. Annotation flow (`@FhirAccess`)

```mermaid
sequenceDiagram
    participant Client
    participant Sec as Spring Security (JWT)
    participant Aspect as FhirAccessAspect (PEP)
    participant Sub as SubjectResolver
    participant Res as FhirResourceResolver
    participant Svc as AuthorizationService → PDP
    participant Ctrl as Controller method

    Client->>Sec: GET /api/patients/100  (Bearer JWT)
    Sec->>Sec: validate JWT, set SecurityContext
    Sec->>Aspect: invoke @FhirAccess method (AOP proxy)
    Aspect->>Sub: resolve(Authentication) → Subject
    Aspect->>Aspect: read @FhirResourceId arg → Patient/100
    Aspect->>Res: resolve("Patient","100") → org, assignedClinician
    Aspect->>Svc: checkAccess(context)
    alt permitted
        Svc-->>Aspect: Decision(PERMIT [+LIMITED_VIEW])
        Aspect->>Ctrl: proceed (decision bound to thread)
        Ctrl-->>Client: 200 (full or limited view)
    else denied
        Svc-->>Aspect: throws FhirAccessDeniedException
        Aspect-->>Client: 403 {"status":403,"message":"Access Denied"}
    end
```

`@FhirAccess` resolution: method-level annotation wins, else type-level. Required permissions are the
explicit ones, else derived from `(resource, action)` by the `PermissionMapper`. The decision (with
obligations) is bound to the thread via `AuthorizationDecisionHolder` so the method can honour
`LIMITED_VIEW`.

## 6. FHIR interceptor flow (HAPI)

```mermaid
sequenceDiagram
    participant Client
    participant Sec as Spring Security filter
    participant HAPI as RestfulServer
    participant Hook as HapiFhirAuthorizationInterceptor (PEP)
    participant Svc as AuthorizationService → PDP
    participant RP as ResourceProvider

    Client->>Sec: GET /fhir/Patient/100 (Bearer JWT)
    Sec->>HAPI: authenticated request
    HAPI->>Hook: SERVER_INCOMING_REQUEST_PRE_HANDLED(op, requestDetails)
    Hook->>Hook: map RestOperationTypeEnum → FhirAction; extract type/id
    Hook->>Svc: authorize(context)
    alt permitted
        Hook-->>HAPI: continue
        HAPI->>RP: read/search/...
        RP-->>Client: 200 FHIR resource
    else denied
        Hook-->>Client: throws ForbiddenOperationException → 403 OperationOutcome
    end
```

`metadata`/CapabilityStatement and other non-resource operations are intentionally not access-controlled.

## 7. JWT flow

```mermaid
flowchart LR
    JWT[Bearer JWT] --> RS[Spring Security OAuth2 Resource Server]
    RS --> DEC[JwtDecoder<br/>HS256 secret - dev / JWKS - prod]
    DEC --> CONV[FhirJwtAuthenticationConverter<br/>roles+perms → authorities]
    CONV --> SC[SecurityContext: JwtAuthenticationToken]
    SC --> SUBR[JwtSubjectResolver]
    SUBR --> SUBJ[Subject: userId, roles, permissions,<br/>organization, department, specialty, state, region]
```

Claim names are configurable (`fhir-security.jwt.*`). Roles/permissions may be a JSON array or a
space/comma-separated string. Example token payload:

```json
{ "sub": "123", "roles": ["CLINICIAN"], "organization": "hospital-a", "department": "cardiology" }
```

## 8. RBAC engine design

- `PermissionRegistry` holds the global `role → permissions` map plus per-tenant overrides; it computes
  a subject's **effective permissions** = union of (permissions granted by each role, tenant override
  first) + direct permissions on the subject. Optionally memoized via a `Cache`.
- `RbacEngine.evaluate` checks the request's required **roles** (any-of) and required **permissions**
  (any-of, or all-of when `requireAllPermissions`). Required permissions are explicit or derived from
  `(resourceType, action)` by `DefaultPermissionMapper` (`Patient` + `READ` → `PATIENT_READ`).
- Returns `NOT_APPLICABLE` when the request declares no RBAC constraint. Attaches a `LIMITED_VIEW`
  obligation when the only granted required permission(s) are `*_LIMITED` — enabling one endpoint to
  serve full vs minimized data by role.

## 9. ABAC engine design

`AbacEngine` evaluates every `AbacRule` whose `supports(context)` is true and combines with
deny-overrides. Built-ins:

- **`SameOrganizationRule`** — `subject.organization == resource.organization` (tenant isolation).
- **`AssignedClinicianRule`** — for `CLINICIAN`, `resource.assignedClinician == subject.userId`.
- **`SpelAbacRule`** — declarative rules from `fhir-security.abac.rules`, each a SpEL condition over a
  `ContextRoot` (`subject`, `resource`, `request`, `environment`, `tenant`) with an `effect`
  (`REQUIRE`/`ALLOW`/`DENY`) and optional resource/role applicability. Fail-secure on evaluation error.

Relationship rules need resource attributes (org, assigned clinician) that aren't known at intercept
time — the `FhirResourceResolver` PIP loads them, and the PEP swaps the enriched resource onto the
context before ABAC runs.

## 10. Multi-tenant flow

```mermaid
flowchart TD
    S[Subject from JWT] --> TR[TenantResolver]
    TR -->|default: subject.organization| T[tenantId]
    T --> PR[PermissionRegistry: tenant role overrides first, else global]
    T --> ABAC[SameOrganizationRule isolates tenants]
    T --> AUD[tenant stamped on every AuditEvent]
```

Each organization can define its own role→permission overrides and `strict-mode`
(`fhir-security.organizations.<id>`). Tenant isolation is structurally enforced by
`SameOrganizationRule`; cross-tenant access is only possible for `SUPER_ADMIN` (override, audited).

## 11. Audit logging flow

The PDP emits exactly one `AuditEvent` per decision (permit and deny). The default `Slf4jAuditLogger`
writes a single JSON line to the `fhir.security.audit` logger (INFO for permits, WARN for denials) —
route it to an append-only/SIEM sink for compliance. Replace by declaring your own `AuditLogger` bean
(e.g. DB/Kafka). Auditing never breaks the request path; a failure to audit is logged at ERROR.

```json
{"timestamp":"...","user":"777","resource":"Patient/100","action":"READ","decision":"DENIED",
 "organization":"hospital-a","tenant":"hospital-a","decider":"RBAC",
 "reason":"subject lacks required permission(s) [PATIENT_READ] (effective: [ADMIN_ACCESS])",
 "endpoint":"/api/patients/100"}
```

## 12. Caching strategy

Enabled by `fhir-security.cache.enabled=true`. The `PermissionRegistry` memoizes effective-permission
sets in a Spring `Cache` keyed by `tenant | sorted-roles | sorted-direct-permissions`. The
`CacheManager` is whatever the app provides — Caffeine (the sample), Redis (`RedisCacheManager`), or the
framework's in-memory `ConcurrentMapCacheManager` fallback. **Authorization *decisions* are not cached
by default** (context-sensitive; would weaken fail-closed guarantees); a short-TTL decision cache is
reserved (`CacheNames.DECISIONS`) for advanced use.

## 13. Auto-configuration design

| Auto-configuration | Responsibility | Key conditions |
|---|---|---|
| `FhirSecurityAutoConfiguration` | PDP, RBAC/ABAC engines, resolvers, audit, `AuthorizationService` | `@ConditionalOnProperty(fhir-security.enabled, matchIfMissing)`; all beans `@ConditionalOnMissingBean` |
| `FhirSecurityWebAutoConfiguration` | JWT converter, HS256 `JwtDecoder` (dev), `SecurityFilterChain`, 401/403 handlers, `@RestControllerAdvice` | `@ConditionalOnWebApplication(SERVLET)`; ordered **before** Boot's default servlet security so the JWT chain wins |
| `FhirAccessInterceptorAutoConfiguration` | `FhirAccessAspect`; HAPI interceptor (nested, `@ConditionalOnClass`) | HAPI bean only when `ca.uhn.fhir.interceptor.api.Hook` is present |
| `FhirAccessCacheAutoConfiguration` | in-memory `CacheManager` fallback | `@ConditionalOnProperty(fhir-security.cache.enabled)` + `@ConditionalOnMissingBean(CacheManager)` |

Every bean backs off if the application defines its own, so the framework is fully overridable.

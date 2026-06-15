# FHIR Security Layer

A plug-and-play **Spring Boot starter** that adds a centralized **RBAC + ABAC** authorization layer on
top of EHR/FHIR integrations (Epic, Cerner, Athenahealth, Meditech, Allscripts, HAPI FHIR). Add one
dependency, write a little YAML, and every `@FhirAccess`-annotated method and every embedded HAPI FHIR
request is authorized by a single, auditable policy engine — no duplicated security code across apps.

> Status: **implemented and verified**. Both projects build on Java 21 / Spring Boot 4.1, all tests
> pass, and the sample app has been run and exercised end-to-end over HTTP (see [Live demo](#live-demo)).

This repository contains **two Maven projects**:

| Project | What it is |
|---|---|
| [`fhir-security-layer/`](fhir-security-layer) | The reusable library / Spring Boot starter (the framework). Published as `com.mb:fhir-security-layer`. |
| [`fhir-security-layer-integration/`](fhir-security-layer-integration) | A runnable POC app that consumes the starter and embeds a HAPI FHIR R4 server. |

📚 **Docs:** [Architecture](docs/ARCHITECTURE.md) · [Configuration reference](docs/CONFIGURATION.md) ·
[Publishing & deployment](docs/PUBLISHING-DEPLOYMENT.md) · [Roadmap & best practices](docs/ROADMAP-BEST-PRACTICES.md)

---

## Why

EHRs authenticate users and enforce their own scopes, but healthcare organizations need *additional*,
business-level authorization: a clinician may only see their assigned patients; a delegate gets a
minimized view; operations staff get admin tooling; tenants must be isolated. Re-implementing that in
every application is duplicative and risky. This library standardizes it as a dependency.

```
  Application  ──►  fhir-security-layer  ──►  FHIR client  ──►  Epic / Cerner / HAPI FHIR
                    (RBAC + ABAC + audit)
```

## Architecture in one picture

The design follows the **XACML** separation of concerns:

```
                 ┌──────────────────────── Policy Enforcement Points (PEP) ───────────────────────┐
   HTTP request  │  @FhirAccess AOP aspect   ·   HAPI FHIR server interceptor   ·   manual calls   │
                 └───────────────────────────────────────────┬───────────────────────────────────┘
                                                              ▼
                                          AuthorizationService ──► PolicyDecisionPoint (PDP)
                                                              │     deny-overrides / fail-closed
                          ┌───────────────────────────────────┼───────────────────────────────────┐
                          ▼                                   ▼                                    ▼
                      RBAC engine                         ABAC engine                       custom AccessRules
                  (roles → permissions)        (same-org, assigned-clinician, SpEL)        (auto-discovered beans)
                          │                                   │
                          └────────────── Policy Information Points (PIP) ──────────────┐
                            SubjectResolver (JWT) · FhirResourceResolver · TenantResolver
                                                              │
                                                              ▼
                                                   AuditLogger (structured JSON)

   Policy Administration Point (PAP): fhir-security.* in application.yml
```

- **PEP** — where access is enforced: the `@FhirAccess` AOP aspect and the HAPI `RestfulServer` interceptor.
- **PDP** — `PolicyDecisionPoint` combines RBAC + ABAC + custom rules (default **deny-overrides**, fail-closed).
- **PIP** — resolvers that supply attributes: subject (from JWT), resource attributes, tenant.
- **PAP** — the `fhir-security.*` YAML.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full HLD/LLD, class diagram, and sequence/flow
diagrams (authorization, annotation, interceptor, JWT, audit, multi-tenant).

## Features

- ✅ **RBAC** — roles → permissions, with per-tenant overrides. Standard roles: `CLINICIAN`, `DELEGATE`,
  `OPERATIONS`, `STATE_BOARD`, `ADMIN`, `SUPER_ADMIN` (any custom role works too).
- ✅ **ABAC** — built-in `SameOrganizationRule` (tenant isolation) and `AssignedClinicianRule`
  (`patient.assignedClinician == user.id`), plus **declarative SpEL rules** in YAML.
- ✅ **Annotation-based** authorization via `@FhirAccess` (AOP) with `@FhirResourceId`/`@FhirResourceType`.
- ✅ **FHIR request interception** — a HAPI `RestfulServer` interceptor authorizes Patient/Observation/
  Practitioner/Encounter read/search/update/delete with no per-provider code.
- ✅ **JWT integration** — Spring Security OAuth2 resource server; configurable claim mapping.
- ✅ **Multi-tenant** — per-organization role/permission overrides, strict-mode, tenant isolation.
- ✅ **Audit logging** — one structured JSON record per decision (permit & deny).
- ✅ **Obligations** — e.g. `LIMITED_VIEW` lets one endpoint return full data to a clinician and a
  minimized projection to a delegate.
- ✅ **Caching** — optional permission cache via Spring's `CacheManager` (Caffeine/Redis pluggable).
- ✅ **Spring Boot auto-configuration** — zero manual bean registration; everything is
  `@ConditionalOnMissingBean` and overridable.
- ✅ **Extensible** — drop in a `@Component implements AccessRule` and it's auto-discovered.

## Roles & permissions (sample policy)

| Role | Permissions (sample `application.yml`) |
|---|---|
| `CLINICIAN` | `PATIENT_READ`, `PATIENT_UPDATE`, `OBSERVATION_READ`, `ENCOUNTER_READ`, `PRACTITIONER_READ` |
| `DELEGATE` | `PATIENT_READ_LIMITED`, `OBSERVATION_READ` |
| `OPERATIONS` | `ADMIN_ACCESS` |
| `STATE_BOARD` | `REGULATORY_READ` |
| `ADMIN` | `PATIENT_READ`, `PATIENT_UPDATE`, `PATIENT_DELETE`, `OBSERVATION_READ`, `ADMIN_ACCESS` |
| `SUPER_ADMIN` | everything + policy override (still audited) |

## Quickstart (consuming app)

**1. Add the dependency** (after publishing the library, or `mvn install` it locally):

```xml
<dependency>
    <groupId>com.mb</groupId>
    <artifactId>fhir-security-layer</artifactId>
    <version>0.0.1-SNAPSHOT</version>
</dependency>
```

**2. Declare your policy** in `application.yml` (see the [configuration reference](docs/CONFIGURATION.md)):

```yaml
fhir-security:
  roles:
    CLINICIAN: { permissions: [PATIENT_READ, PATIENT_UPDATE] }
    DELEGATE:  { permissions: [PATIENT_READ_LIMITED] }
  abac:
    same-organization: true
    assigned-clinician: true
  jwt:
    secret: "${JWT_SECRET}"        # or use spring.security.oauth2.resourceserver.jwt.* for a real IdP
```

**3. Annotate** your endpoints/services:

```java
@FhirAccess(resource = "Patient", action = "READ",
            permissions = {"PATIENT_READ", "PATIENT_READ_LIMITED"})
@GetMapping("/api/patients/{id}")
public PatientView getPatient(@FhirResourceId @PathVariable String id) {
    PatientRecord r = patientService.require(id);
    return AuthorizationDecisionHolder.hasObligation(Obligation.LIMITED_VIEW)
            ? PatientView.limited(r) : PatientView.full(r);
}
```

That's it — RBAC, ABAC, audit, and 403/401 rendering are all wired automatically.

## Build & run

```bash
# 1) Build + install the library to your local Maven repo
cd fhir-security-layer
mvn clean install

# 2) Run the sample app (embedded HAPI FHIR server included)
cd ../fhir-security-layer-integration
mvn spring-boot:run        # serves on http://localhost:8080
```

Requires **JDK 21** and **Maven 3.9+**.

## Live demo

The sample ships a **dev-only** token endpoint so you can drive it with curl. (Verified output below.)

```bash
# Mint a dev token (NEVER do this in production — tokens come from your IdP)
CLIN=$(curl -s -XPOST "localhost:8080/auth/token?userId=123&role=CLINICIAN&organization=hospital-a" | jq -r .access_token)
DELE=$(curl -s -XPOST "localhost:8080/auth/token?userId=456&role=DELEGATE&organization=hospital-a"  | jq -r .access_token)
OPS=$(curl  -s -XPOST "localhost:8080/auth/token?userId=777&role=OPERATIONS&organization=hospital-a" | jq -r .access_token)

curl -H "Authorization: Bearer $CLIN" localhost:8080/api/patients/100   # 200 full
curl -H "Authorization: Bearer $DELE" localhost:8080/api/patients/100   # 200 limited
curl -H "Authorization: Bearer $OPS"  localhost:8080/api/patients/100   # 403
curl                                  localhost:8080/api/patients/100   # 401
```

| Request | Result (verified) |
|---|---|
| CLINICIAN `GET /api/patients/100` | `200` — full record incl. SSN, `"view":"FULL"` |
| DELEGATE `GET /api/patients/100` | `200` — `ssn/diagnosis/phone = null`, `"view":"LIMITED"` |
| OPERATIONS `GET /api/patients/100` | `403 {"status":403,"message":"Access Denied"}` |
| No token | `401 {"status":401,"message":"Unauthorized"}` |
| CLINICIAN `GET /api/patients/200` (hospital-b) | `403` — ABAC cross-organization block |
| OPERATIONS `GET /api/admin/users` | `200`; CLINICIAN → `403` |
| CLINICIAN `GET /fhir/Patient/100` | `200` FHIR `Patient` |
| OPERATIONS `GET /fhir/Patient/100` | `403` FHIR `OperationOutcome` (interceptor) |

Each decision emits an audit line on the `fhir.security.audit` logger, e.g.:

```json
{"timestamp":"2026-06-15T18:48:22Z","user":"123","resource":"Patient/100","action":"READ",
 "decision":"ALLOWED","organization":"hospital-a","tenant":"hospital-a","decider":"PDP",
 "reason":"granted by [RBAC, ABAC]","endpoint":"/api/patients/100"}
```

## Tech stack

Java 21 · Spring Boot 4.1 · Spring Framework 7 · Spring Security 7 (OAuth2 resource server / JWT) ·
Spring AOP/AspectJ · HAPI FHIR 8.10 (R4) · Maven · JUnit 5. Optional: Caffeine/Redis cache.

## Testing

Per the project brief, tests are intentionally minimal but representative (RBAC pass/fail, ABAC,
PDP combination, and an end-to-end annotation/RBAC/ABAC MockMvc test) — ~11 unit tests in the library
and 6 web tests in the sample. The investment is in the framework, security, and documentation.

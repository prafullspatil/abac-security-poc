# fhir-security-layer

The reusable **Spring Boot starter** that adds centralized **RBAC + ABAC** authorization to FHIR/EHR
integrations. This single artifact contains both the framework engine and its Spring Boot
auto-configuration. See the [repository README](../README.md) and [docs](../docs) for the full picture.

## Coordinates

```xml
<dependency>
  <groupId>com.mb</groupId>
  <artifactId>fhir-security-layer</artifactId>
  <version>0.0.1-SNAPSHOT</version>
</dependency>
```

Build & install locally:

```bash
mvn clean install
```

Requires JDK 21. Built on Spring Boot 4.1 / Spring Framework 7 / Spring Security 7, with optional
HAPI FHIR 8.x support.

## What you get by adding it

- Auto-configured JWT resource-server `SecurityFilterChain` (ordered before Boot's default), `403/401`
  JSON handlers, and an `@RestControllerAdvice` rendering `{"status":403,"message":"Access Denied"}`.
- The `@FhirAccess` AOP enforcement point and, when HAPI is present, a `RestfulServer` interceptor.
- The RBAC + ABAC engines, the `PolicyDecisionPoint`, `AuthorizationService`, JWT subject resolution,
  tenant resolution, and audit — all `@ConditionalOnMissingBean` so you can override any piece.

## Public API surface (for SemVer)

- Annotations: `@FhirAccess`, `@FhirResourceId`, `@FhirResourceType`
- SPIs (`spi` package): `AccessRule`, `SubjectResolver`, `FhirResourceResolver`, `TenantResolver`,
  `PermissionMapper`, `AuditLogger`
- Model (`model` package): `Subject`, `FhirResource`, `RequestContext`, `EnvironmentContext`,
  `AuthorizationContext`, `Decision`, `Obligation`, `FhirAction`, `AccessDecision`, `StandardRoles`,
  `StandardPermissions`
- Service: `AuthorizationService`; Context helpers: `AuthorizationDecisionHolder`, `TenantContextHolder`
- Properties: `fhir-security.*` (`FhirSecurityProperties`)

## Key design notes

- **Jackson-free core** — audit JSON is serialized by hand so the library is neutral to the consuming
  app's Jackson 2/3 choice (Spring Boot 4 defaults to Jackson 3).
- **HAPI is optional** — `hapi-fhir-*` are `optional` dependencies; the interceptor is only wired when
  HAPI is on the classpath (`@ConditionalOnClass`).
- **Library packaging** — plain jar (no `spring-boot-maven-plugin` repackage), so it is consumable as a
  dependency.

For configuration, architecture, and publishing details see [`../docs`](../docs).

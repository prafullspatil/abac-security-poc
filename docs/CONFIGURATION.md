# Configuration Reference

All configuration lives under the `fhir-security` prefix (bound by `FhirSecurityProperties`). Adding the
starter auto-configures sensible defaults; you typically only declare roles, ABAC toggles, and JWT.

## Full reference

```yaml
fhir-security:
  enabled: true                      # master switch (default true)
  super-admin-override: true         # SUPER_ADMIN bypasses policy (still audited) (default true)
  combining-algorithm: DENY_OVERRIDES # or PERMIT_OVERRIDES (default DENY_OVERRIDES, fail-closed)
  environment: dev                   # surfaced to rules via the environment context

  # ---- RBAC: role -> permissions ------------------------------------------------
  roles:
    CLINICIAN:   { permissions: [PATIENT_READ, PATIENT_UPDATE, OBSERVATION_READ] }
    DELEGATE:    { permissions: [PATIENT_READ_LIMITED] }
    OPERATIONS:  { permissions: [ADMIN_ACCESS] }
    STATE_BOARD: { permissions: [REGULATORY_READ] }
    ADMIN:       { permissions: [PATIENT_READ, PATIENT_UPDATE, PATIENT_DELETE, ADMIN_ACCESS] }
    SUPER_ADMIN: { permissions: [PATIENT_READ, PATIENT_UPDATE, PATIENT_DELETE, ADMIN_ACCESS] }

  # ---- Multi-tenant overrides ---------------------------------------------------
  organizations:
    hospital-a:
      strict-mode: true
      roles:                          # optional per-tenant role overrides (win over global)
        DELEGATE: { permissions: [PATIENT_READ_LIMITED, OBSERVATION_READ] }
    hospital-b:
      strict-mode: false

  # ---- ABAC ---------------------------------------------------------------------
  abac:
    same-organization: true           # built-in tenant isolation rule (default true)
    assigned-clinician: true          # built-in clinician-owns-patient rule (default true)
    rules:                            # declarative SpEL rules
      - name: state-board-same-state
        when: "subject.state == resource.attributes['state']"
        effect: REQUIRE               # REQUIRE | ALLOW | DENY  (default REQUIRE)
        applies-to-roles: [STATE_BOARD]
        applies-to-resources: []      # empty = all resource types
        order: 100

  # ---- JWT claim mapping --------------------------------------------------------
  jwt:
    secret: "${JWT_SECRET:}"          # HS256 secret for DEV (>=32 chars). Omit when using a real IdP.
    user-id-claim: sub
    roles-claim: roles                # also reads conventional "role"/"roles" automatically
    permissions-claim: permissions
    organization-claim: organization
    department-claim: department
    specialty-claim: specialty
    state-claim: state
    region-claim: region
    authority-prefix: "ROLE_"         # roles exposed to Spring as ROLE_<name>

  # ---- Audit --------------------------------------------------------------------
  audit:
    enabled: true                     # false -> NoOpAuditLogger

  # ---- Cache --------------------------------------------------------------------
  cache:
    enabled: false                    # memoize effective permissions
    ttl-seconds: 300
    maximum-size: 10000

  # ---- Web / security -----------------------------------------------------------
  web:
    configure-security: true          # false -> bring your own SecurityFilterChain
    public-paths: [/actuator/health/**]
    access-denied-message: "Access Denied"   # 403 body message
    unauthorized-message: "Unauthorized"      # 401 body message
```

## JWT: development vs production

- **Development** (this sample): set `fhir-security.jwt.secret` (≥ 32 chars). The starter auto-configures
  a symmetric HS256 `JwtDecoder`, and the sample's `/auth/token` endpoint mints matching tokens.
- **Production**: omit the secret and configure a real identity provider / SMART-on-FHIR authorization
  server with standard Spring Boot properties — the starter uses the resulting `JwtDecoder` as-is:

  ```yaml
  spring:
    security:
      oauth2:
        resourceserver:
          jwt:
            issuer-uri: https://idp.example.com/realms/healthcare
            # or: jwk-set-uri: https://idp.example.com/.well-known/jwks.json
  ```

### Example token payloads

```json
// CLINICIAN
{ "sub": "123", "roles": ["CLINICIAN"], "organization": "hospital-a", "department": "cardiology" }
// DELEGATE
{ "sub": "456", "roles": ["DELEGATE"], "organization": "hospital-a" }
// OPERATIONS
{ "sub": "777", "roles": ["OPERATIONS"], "organization": "hospital-a" }
// STATE_BOARD (with a state attribute for the SpEL rule)
{ "sub": "900", "roles": ["STATE_BOARD"], "organization": "state-board", "state": "CA" }
```

## Example APIs (sample app)

| Method & path | Annotation | Notes |
|---|---|---|
| `GET /api/patients/{id}` | `@FhirAccess(resource=Patient, action=READ, permissions={PATIENT_READ, PATIENT_READ_LIMITED})` | full vs limited via `LIMITED_VIEW` obligation |
| `GET /api/patients?family=` | `@FhirAccess(resource=Patient, action=SEARCH, permissions={PATIENT_READ, PATIENT_READ_LIMITED})` | results scoped to caller's tenant |
| `PUT /api/patients/{id}` | `@FhirAccess(roles={CLINICIAN, ADMIN}, resource=Patient, action=UPDATE, permission=PATIENT_UPDATE)` | |
| `DELETE /api/patients/{id}` | `@FhirAccess(roles={ADMIN, SUPER_ADMIN}, resource=Patient, action=DELETE, permission=PATIENT_DELETE)` | |
| `GET /api/admin/users` | `@FhirAccess(roles={OPERATIONS, ADMIN, SUPER_ADMIN}, permission=ADMIN_ACCESS)` | no resource → RBAC-only |
| `GET /fhir/Patient/{id}` | HAPI interceptor | server-side enforcement |
| `POST /auth/token` | public (dev only) | mints HS256 JWTs |

## Overriding framework beans

Every framework bean is `@ConditionalOnMissingBean`. To customize, declare your own — it wins automatically:

```java
@Component
public class MyResourceResolver implements FhirResourceResolver { /* load from EMPI / FHIR server */ }

@Component
public class AfterHoursRule implements AccessRule { /* auto-discovered custom rule */ }

@Bean
public AuditLogger kafkaAuditLogger(KafkaTemplate<String,String> kafka) { /* replace Slf4j default */ }
```

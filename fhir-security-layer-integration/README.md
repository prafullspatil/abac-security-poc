# fhir-security-layer-integration

A runnable POC that consumes the [`fhir-security-layer`](../fhir-security-layer) starter and embeds a
**HAPI FHIR R4** server, demonstrating RBAC + ABAC authorization for CLINICIAN / DELEGATE / OPERATIONS.

## What it shows

- `@FhirAccess` authorization on REST controllers (`PatientController`, `AdminController`).
- An **embedded HAPI `RestfulServer`** at `/fhir/*` guarded by the starter's `HapiFhirAuthorizationInterceptor`.
- A `FhirResourceResolver` (`SamplePatientResourceResolver`) feeding ABAC the patient's org + assigned clinician.
- A custom `AccessRule` (`DelegateBusinessHoursRule`) auto-discovered by the engine.
- A Caffeine `CacheManager` plugged into the permission cache.
- A **dev-only** `/auth/token` endpoint that mints HS256 JWTs so you can drive it with curl.

## Run

```bash
# Build & install the library first (one time)
cd ../fhir-security-layer && mvn clean install

# Then run this app (http://localhost:8080)
cd ../fhir-security-layer-integration && mvn spring-boot:run
```

Requires JDK 21.

## Seed data

| Patient | Organization | Assigned clinician |
|---|---|---|
| `100` Alice Anderson | hospital-a | `123` |
| `101` Carol Carter | hospital-a | `456` |
| `200` Bob Brown | hospital-b | `999` |

## Demo (verified)

```bash
mint() { curl -s -XPOST "localhost:8080/auth/token?userId=$1&role=$2&organization=$3" | jq -r .access_token; }
CLIN=$(mint 123 CLINICIAN hospital-a)
DELE=$(mint 456 DELEGATE  hospital-a)
OPS=$( mint 777 OPERATIONS hospital-a)

# RBAC + ABAC + obligations on one endpoint
curl -H "Authorization: Bearer $CLIN" localhost:8080/api/patients/100   # 200, "view":"FULL" (SSN present)
curl -H "Authorization: Bearer $DELE" localhost:8080/api/patients/100   # 200, "view":"LIMITED" (SSN null)
curl -H "Authorization: Bearer $OPS"  localhost:8080/api/patients/100   # 403 {"status":403,"message":"Access Denied"}
curl                                  localhost:8080/api/patients/100   # 401 {"status":401,"message":"Unauthorized"}

# ABAC tenant isolation: hospital-a clinician cannot read a hospital-b patient
curl -H "Authorization: Bearer $CLIN" localhost:8080/api/patients/200   # 403

# Admin API (RBAC only — no FHIR resource)
curl -H "Authorization: Bearer $OPS"  localhost:8080/api/admin/users    # 200
curl -H "Authorization: Bearer $CLIN" localhost:8080/api/admin/users    # 403

# Embedded HAPI FHIR server — same policy, enforced by the interceptor
curl -H "Authorization: Bearer $CLIN" -H "Accept: application/fhir+json" localhost:8080/fhir/Patient/100  # 200 Patient
curl -H "Authorization: Bearer $OPS"  -H "Accept: application/fhir+json" localhost:8080/fhir/Patient/100  # 403 OperationOutcome
```

Watch the `fhir.security.audit` log for one JSON record per decision.

## Configuration

Policy lives in [`src/main/resources/application.yml`](src/main/resources/application.yml). See the
[configuration reference](../docs/CONFIGURATION.md). To enforce DELEGATE business hours, set
`sample.delegate.start-hour`/`end-hour` (default 0–24 = always allowed).

> ⚠️ `/auth/token` and the HS256 secret are **development conveniences only**. In production, validate
> tokens from your IdP via `spring.security.oauth2.resourceserver.jwt.*` and remove the dev endpoint.

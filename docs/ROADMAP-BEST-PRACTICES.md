# Future Enhancements & Enterprise Best Practices

## Future enhancements

| Area | Enhancement |
|---|---|
| **Row/collection security** | First-class result filtering for searches/bundles (the engine authorizes the operation + instance today; collection scoping is currently the app's responsibility, demonstrated in the sample). Add a `ResourceFilter` SPI. |
| **SMART on FHIR** | Native parsing of SMART scopes (`patient/Patient.read`, `user/*.*`) and launch context (`patient`, `encounter`) into the `Subject`/`RequestContext`. |
| **Policy as data** | Load roles/permissions/ABAC rules from a database or a policy service (OPA/Rego, Cedar) with hot-reload, in addition to YAML. |
| **Consent & break-glass** | Patient-consent directives and an audited break-glass (emergency override) flow with mandatory justification and alerting. |
| **Field-level policy** | Generalize obligations into declarative field masking/redaction per role/purpose-of-use. |
| **Reactive stack** | WebFlux PEP + reactive `JwtSubjectResolver` for `spring-boot-starter-webflux` apps. |
| **Decision cache** | Opt-in short-TTL decision cache keyed by a context hash (reserved as `CacheNames.DECISIONS`). |
| **Admin/observability** | Endpoint to introspect effective permissions for a subject; Micrometer metrics for permit/deny rates and rule timings; OpenTelemetry spans. |
| **Outbound enforcement** | A HAPI *client* interceptor that authorizes outbound calls to Epic/Cerner against the current subject before they leave the app. |
| **Testing kit** | A `fhir-security-test` module with `@WithFhirUser` and assertion helpers. |

## Enterprise security best practices (applied here, and to keep)

- **Fail secure / least privilege** — default-deny with deny-overrides; a rule that doesn't apply
  (`NOT_APPLICABLE`) never grants. Grant the narrowest permission set per role.
- **Defense in depth** — authenticate at the edge (JWT resource server), authorize at the PEP
  (annotation + FHIR interceptor), and isolate tenants structurally (`SameOrganizationRule`). Don't rely
  on a single layer.
- **Validate, don't trust, the token** — the resource server verifies signature/issuer/expiry; the
  framework only reads claims after validation. Use asymmetric (JWKS) keys in production; never expose
  a dev HS256 secret or token-minting endpoint.
- **Prevent privilege escalation & role spoofing** — roles come only from the verified token; the
  `SUPER_ADMIN` override is explicit, configurable, and **always audited** (with an `ALERT` obligation).
- **Audit everything** — one immutable record per decision (permit and deny) to an append-only sink;
  align retention with HIPAA. Auditing failures are logged but never block requests.
- **Minimum necessary (HIPAA)** — obligations (`LIMITED_VIEW`) return only the data a role needs;
  prefer redacted projections over full payloads.
- **No secrets in source/config** — inject via environment/secret manager; the sample's defaults are
  clearly marked dev-only.
- **Override, don't fork** — every bean is `@ConditionalOnMissingBean`; customize via your own beans
  and `AccessRule` components rather than modifying the library.
- **Keep policy reviewable** — express policy as configuration/SpEL so security and compliance can
  review it without reading Java; keep custom rules small and named for clear audit reasons.
- **Test the deny paths** — include cross-tenant, role-spoofing, token-tampering, and privilege-
  escalation cases in CI; treat a security auto-config startup failure as fatal.
- **Stay current** — track the supported Spring Boot/Security major; apply CVE patches promptly
  (Spring Security, Nimbus JOSE, HAPI FHIR).

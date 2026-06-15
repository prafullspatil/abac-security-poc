# Publishing, Versioning & Deployment Guide

## 1. Maven publishing

The library is a normal library jar (no `spring-boot-maven-plugin` repackage). It is published under
the coordinate the consuming app references:

```xml
<dependency>
  <groupId>com.mb</groupId>            <!-- or com.company.security for an org coordinate -->
  <artifactId>fhir-security-layer</artifactId>
  <version>1.0.0</version>
</dependency>
```

### 1a. Local / internal (fastest path)

```bash
cd fhir-security-layer
mvn clean install          # installs to ~/.m2 for local consumers
```

### 1b. Private Nexus / Artifactory

Add a `distributionManagement` block and deploy:

```xml
<distributionManagement>
  <repository>
    <id>nexus-releases</id>
    <url>https://nexus.internal/repository/maven-releases/</url>
  </repository>
  <snapshotRepository>
    <id>nexus-snapshots</id>
    <url>https://nexus.internal/repository/maven-snapshots/</url>
  </snapshotRepository>
</distributionManagement>
```

```bash
mvn -DskipTests deploy     # credentials come from ~/.m2/settings.xml <server> entries
```

### 1c. Maven Central (Sonatype Central Portal)

Central requires a group you own (e.g. `io.github.<you>` or a verified domain), sources + javadoc jars,
and GPG signatures. A ready `release` profile pattern:

```xml
<profile>
  <id>release</id>
  <build>
    <plugins>
      <plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-source-plugin</artifactId>
        <executions><execution><id>attach-sources</id><goals><goal>jar-no-fork</goal></goals></execution></executions></plugin>
      <plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-javadoc-plugin</artifactId>
        <executions><execution><id>attach-javadocs</id><goals><goal>jar</goal></goals></execution></executions></plugin>
      <plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-gpg-plugin</artifactId>
        <executions><execution><id>sign</id><phase>verify</phase><goals><goal>sign</goal></goals></execution></executions></plugin>
      <plugin><groupId>org.sonatype.central</groupId><artifactId>central-publishing-maven-plugin</artifactId>
        <version>0.5.0</version><extensions>true</extensions>
        <configuration><publishingServerId>central</publishingServerId><autoPublish>false</autoPublish></configuration></plugin>
    </plugins>
  </build>
</profile>
```

```bash
mvn -Prelease clean deploy
```

> Central rejects `0.0.1-SNAPSHOT`; cut a release version (e.g. `1.0.0`). Ensure the POM has `name`,
> `description`, `url`, `licenses`, `developers`, and `scm` (the parent POM pattern documents these).

## 2. Versioning strategy (SemVer)

Follow **Semantic Versioning** because this is a shared library:

- **MAJOR** — breaking changes to the public API: the `@FhirAccess` attributes, the SPI interfaces
  (`AccessRule`, `SubjectResolver`, `FhirResourceResolver`, `TenantResolver`, `AuditLogger`,
  `PermissionMapper`), the `model` types, or the `fhir-security.*` property schema.
- **MINOR** — backwards-compatible additions (new built-in rules, new optional properties, new beans).
- **PATCH** — bug/security fixes, no API change.

Conventions: keep SPI changes additive (default methods); deprecate for one MINOR before removing;
publish a CHANGELOG; align the major line with the supported Spring Boot major (this release targets
Boot 4.x / Framework 7 / Security 7). Use `-SNAPSHOT` only for internal pre-release.

## 3. Deployment guide (consuming app)

The library is deployed as part of the application that depends on it — there is nothing to run
standalone. Per-environment guidance:

1. **Authentication** — point the resource server at your IdP
   (`spring.security.oauth2.resourceserver.jwt.issuer-uri`); never ship the dev HS256 secret or the
   `/auth/token` endpoint to production.
2. **Secrets** — inject `JWT_SECRET`/IdP config via environment or a secrets manager (Vault, AWS/GCP
   secrets), never in `application.yml`.
3. **Audit sink** — route the `fhir.security.audit` logger to an append-only store/SIEM; provide a
   custom `AuditLogger` bean for DB/Kafka. Retain per your compliance policy (HIPAA).
4. **Cache** — for multi-instance deployments use a shared `RedisCacheManager` (add
   `spring-boot-starter-data-redis`) so permission caches are consistent; or leave caching off.
5. **Fail-closed** — keep `combining-algorithm: DENY_OVERRIDES`. Treat startup failures of the
   security auto-config as fatal (don't run unsecured).
6. **Observability** — expose `/actuator/health` (public) and metrics; alert on audit `DENIED` spikes.
7. **Containerization** — standard Spring Boot image (`mvn spring-boot:build-image` or a JIB/Dockerfile
   on a JRE 21 base). Run behind TLS; the layer assumes transport security is terminated upstream.
8. **Scaling** — the engine is stateless and thread-safe; scale horizontally freely.

### Reference rollout checklist

- [ ] IdP issuer/JWKS configured; dev secret + `/auth/token` removed
- [ ] `fhir-security.roles` / `organizations` reviewed by security & compliance
- [ ] `FhirResourceResolver` implemented against the real patient index / FHIR server
- [ ] Audit forwarded to SIEM; retention configured
- [ ] Redis cache (if multi-instance) or caching disabled
- [ ] Load test with caching on; verify deny-path latency
- [ ] Penetration test: role spoofing, token tampering, cross-tenant access, privilege escalation

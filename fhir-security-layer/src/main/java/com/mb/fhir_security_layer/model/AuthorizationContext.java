package com.mb.fhir_security_layer.model;

/**
 * The complete, self-contained input to an authorization decision. It aggregates the four attribute
 * categories the ABAC model reasons over — {@link Subject subject}, {@link FhirResource resource},
 * {@link RequestContext request}, {@link EnvironmentContext environment} — plus the resolved
 * {@code tenantId} for multi-tenant policy selection.
 *
 * <p>Immutable. The enforcement point builds it; the {@code PolicyDecisionPoint}, RBAC/ABAC engines,
 * and every {@code AccessRule} only read from it. {@link #withResource(FhirResource)} returns a copy
 * with freshly resolved resource attributes (used after a {@code FhirResourceResolver} runs).
 */
public final class AuthorizationContext {

    private final Subject subject;
    private final FhirResource resource;
    private final RequestContext request;
    private final EnvironmentContext environment;
    private final String tenantId;

    private AuthorizationContext(Builder b) {
        this.subject = b.subject;
        this.resource = b.resource == null ? FhirResource.builder().build() : b.resource;
        this.request = b.request == null ? RequestContext.builder().build() : b.request;
        this.environment = b.environment == null ? EnvironmentContext.now(null) : b.environment;
        this.tenantId = b.tenantId;
    }

    public static Builder builder() {
        return new Builder();
    }

    public Subject getSubject() {
        return subject;
    }

    public FhirResource getResource() {
        return resource;
    }

    public RequestContext getRequest() {
        return request;
    }

    public EnvironmentContext getEnvironment() {
        return environment;
    }

    public String getTenantId() {
        return tenantId;
    }

    /** Returns a copy of this context with the resource replaced (e.g. after attribute resolution). */
    public AuthorizationContext withResource(FhirResource resolved) {
        return builder()
                .subject(this.subject)
                .resource(resolved)
                .request(this.request)
                .environment(this.environment)
                .tenantId(this.tenantId)
                .build();
    }

    @Override
    public String toString() {
        return "AuthorizationContext{tenant='" + tenantId + "', " + subject + ", " + resource + ", " + request + '}';
    }

    public static final class Builder {
        private Subject subject;
        private FhirResource resource;
        private RequestContext request;
        private EnvironmentContext environment;
        private String tenantId;

        public Builder subject(Subject subject) {
            this.subject = subject;
            return this;
        }

        public Builder resource(FhirResource resource) {
            this.resource = resource;
            return this;
        }

        public Builder request(RequestContext request) {
            this.request = request;
            return this;
        }

        public Builder environment(EnvironmentContext environment) {
            this.environment = environment;
            return this;
        }

        public Builder tenantId(String tenantId) {
            this.tenantId = tenantId;
            return this;
        }

        public AuthorizationContext build() {
            return new AuthorizationContext(this);
        }
    }
}

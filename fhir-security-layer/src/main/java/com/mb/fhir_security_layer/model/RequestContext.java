package com.mb.fhir_security_layer.model;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Describes the request being authorized (the "how"): the transport details (HTTP method, endpoint),
 * the logical {@link FhirAction}, the target resource type, and the explicit access requirements
 * declared by the enforcement point.
 *
 * <p>The {@code requiredRoles}/{@code requiredPermissions} carry what an {@code @FhirAccess}
 * annotation (or interceptor mapping) demands, so the RBAC engine can evaluate them without coupling
 * to the annotation type. {@code requireAllPermissions} switches between "any of" (default) and
 * "all of" semantics for the required permissions.
 */
public final class RequestContext {

    private final String httpMethod;
    private final String endpoint;
    private final FhirAction action;
    private final String resourceType;
    private final Set<String> requiredRoles;
    private final Set<String> requiredPermissions;
    private final boolean requireAllPermissions;

    private RequestContext(Builder b) {
        this.httpMethod = b.httpMethod;
        this.endpoint = b.endpoint;
        this.action = b.action == null ? FhirAction.UNKNOWN : b.action;
        this.resourceType = b.resourceType;
        this.requiredRoles = Collections.unmodifiableSet(new LinkedHashSet<>(b.requiredRoles));
        this.requiredPermissions = Collections.unmodifiableSet(new LinkedHashSet<>(b.requiredPermissions));
        this.requireAllPermissions = b.requireAllPermissions;
    }

    public static Builder builder() {
        return new Builder();
    }

    public String getHttpMethod() {
        return httpMethod;
    }

    public String getEndpoint() {
        return endpoint;
    }

    public FhirAction getAction() {
        return action;
    }

    public String getResourceType() {
        return resourceType;
    }

    public Set<String> getRequiredRoles() {
        return requiredRoles;
    }

    public Set<String> getRequiredPermissions() {
        return requiredPermissions;
    }

    public boolean isRequireAllPermissions() {
        return requireAllPermissions;
    }

    @Override
    public String toString() {
        return "RequestContext{action=" + action + ", resourceType='" + resourceType
                + "', requiredRoles=" + requiredRoles + ", requiredPermissions=" + requiredPermissions + '}';
    }

    public static final class Builder {
        private String httpMethod;
        private String endpoint;
        private FhirAction action;
        private String resourceType;
        private final Set<String> requiredRoles = new LinkedHashSet<>();
        private final Set<String> requiredPermissions = new LinkedHashSet<>();
        private boolean requireAllPermissions;

        public Builder httpMethod(String httpMethod) {
            this.httpMethod = httpMethod;
            return this;
        }

        public Builder endpoint(String endpoint) {
            this.endpoint = endpoint;
            return this;
        }

        public Builder action(FhirAction action) {
            this.action = action;
            return this;
        }

        public Builder resourceType(String resourceType) {
            this.resourceType = resourceType;
            return this;
        }

        public Builder requiredRoles(Set<String> roles) {
            if (roles != null) {
                this.requiredRoles.addAll(roles);
            }
            return this;
        }

        public Builder requiredRole(String role) {
            if (role != null && !role.isBlank()) {
                this.requiredRoles.add(role);
            }
            return this;
        }

        public Builder requiredPermissions(Set<String> permissions) {
            if (permissions != null) {
                this.requiredPermissions.addAll(permissions);
            }
            return this;
        }

        public Builder requiredPermission(String permission) {
            if (permission != null && !permission.isBlank()) {
                this.requiredPermissions.add(permission);
            }
            return this;
        }

        public Builder requireAllPermissions(boolean requireAll) {
            this.requireAllPermissions = requireAll;
            return this;
        }

        public RequestContext build() {
            return new RequestContext(this);
        }
    }
}

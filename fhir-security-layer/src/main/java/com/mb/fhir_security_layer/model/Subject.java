package com.mb.fhir_security_layer.model;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * The authenticated principal (the "who") that authorization decisions are made for. Built from JWT
 * claims by the {@code SubjectResolver} and exposed to RBAC/ABAC rules via the
 * {@link AuthorizationContext}.
 *
 * <p>Instances are immutable; create them with {@link #builder()}. Collection accessors never return
 * {@code null}.
 */
public final class Subject {

    private final String userId;
    private final Set<String> roles;
    private final Set<String> permissions;
    private final String organization;
    private final String department;
    private final String specialty;
    private final String state;
    private final String region;
    private final Map<String, Object> attributes;

    private Subject(Builder b) {
        this.userId = b.userId;
        this.roles = Collections.unmodifiableSet(new LinkedHashSet<>(b.roles));
        this.permissions = Collections.unmodifiableSet(new LinkedHashSet<>(b.permissions));
        this.organization = b.organization;
        this.department = b.department;
        this.specialty = b.specialty;
        this.state = b.state;
        this.region = b.region;
        this.attributes = Collections.unmodifiableMap(new LinkedHashMap<>(b.attributes));
    }

    public static Builder builder() {
        return new Builder();
    }

    public String getUserId() {
        return userId;
    }

    public Set<String> getRoles() {
        return roles;
    }

    /**
     * Convenience accessor returning the subject's first role (or {@code null} if none) for ergonomic
     * single-role SpEL expressions such as {@code subject.role == 'CLINICIAN'}. Use {@link #getRoles()}
     * / {@link #hasRole(String)} when a subject may hold multiple roles.
     */
    public String getRole() {
        return roles.isEmpty() ? null : roles.iterator().next();
    }

    public Set<String> getPermissions() {
        return permissions;
    }

    public String getOrganization() {
        return organization;
    }

    public String getDepartment() {
        return department;
    }

    public String getSpecialty() {
        return specialty;
    }

    public String getState() {
        return state;
    }

    public String getRegion() {
        return region;
    }

    public Map<String, Object> getAttributes() {
        return attributes;
    }

    public Object getAttribute(String key) {
        return attributes.get(key);
    }

    public boolean hasRole(String role) {
        return roles.contains(role);
    }

    public boolean hasAnyRole(Collection<String> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            return false;
        }
        for (String r : candidates) {
            if (roles.contains(r)) {
                return true;
            }
        }
        return false;
    }

    public boolean hasPermission(String permission) {
        return permissions.contains(permission);
    }

    @Override
    public String toString() {
        return "Subject{userId='" + userId + "', roles=" + roles + ", organization='" + organization + "'}";
    }

    public static final class Builder {
        private String userId;
        private final Set<String> roles = new LinkedHashSet<>();
        private final Set<String> permissions = new LinkedHashSet<>();
        private String organization;
        private String department;
        private String specialty;
        private String state;
        private String region;
        private final Map<String, Object> attributes = new LinkedHashMap<>();

        public Builder userId(String userId) {
            this.userId = userId;
            return this;
        }

        public Builder roles(Collection<String> roles) {
            if (roles != null) {
                this.roles.addAll(roles);
            }
            return this;
        }

        public Builder role(String role) {
            if (role != null && !role.isBlank()) {
                this.roles.add(role);
            }
            return this;
        }

        public Builder permissions(Collection<String> permissions) {
            if (permissions != null) {
                this.permissions.addAll(permissions);
            }
            return this;
        }

        public Builder permission(String permission) {
            if (permission != null && !permission.isBlank()) {
                this.permissions.add(permission);
            }
            return this;
        }

        public Builder organization(String organization) {
            this.organization = organization;
            return this;
        }

        public Builder department(String department) {
            this.department = department;
            return this;
        }

        public Builder specialty(String specialty) {
            this.specialty = specialty;
            return this;
        }

        public Builder state(String state) {
            this.state = state;
            return this;
        }

        public Builder region(String region) {
            this.region = region;
            return this;
        }

        public Builder attribute(String key, Object value) {
            if (key != null) {
                this.attributes.put(key, value);
            }
            return this;
        }

        public Subject build() {
            return new Subject(this);
        }
    }
}

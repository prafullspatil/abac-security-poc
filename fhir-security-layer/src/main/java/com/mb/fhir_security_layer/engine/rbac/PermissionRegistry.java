package com.mb.fhir_security_layer.engine.rbac;

import com.mb.fhir_security_layer.model.Subject;
import org.springframework.cache.Cache;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The role → permission catalogue, with multi-tenant overrides. This is the data side of the RBAC
 * engine: it answers "what is the effective permission set for this subject (in this tenant)?".
 *
 * <p>Permissions are sourced from configuration ({@code fhir-security.roles}) plus per-organization
 * overrides ({@code fhir-security.organizations.<id>.roles}). A subject's effective permissions are
 * the union of: the permissions granted by each of the subject's roles (tenant override taking
 * precedence over the global mapping) plus any direct permissions carried on the subject (e.g. from a
 * {@code permissions} JWT claim).
 *
 * <p>An optional Spring {@link Cache} memoises the computed sets; when {@code null} the registry
 * computes on every call. The registry is immutable after construction and therefore thread-safe.
 */
public class PermissionRegistry {

    private final Map<String, Set<String>> globalRolePermissions;
    private final Map<String, Map<String, Set<String>>> tenantRolePermissions;
    private final Cache permissionCache;

    public PermissionRegistry(Map<String, Set<String>> globalRolePermissions,
                              Map<String, Map<String, Set<String>>> tenantRolePermissions,
                              Cache permissionCache) {
        this.globalRolePermissions = freeze(globalRolePermissions);
        Map<String, Map<String, Set<String>>> frozenTenants = new LinkedHashMap<>();
        if (tenantRolePermissions != null) {
            tenantRolePermissions.forEach((tenant, roles) -> frozenTenants.put(tenant, freeze(roles)));
        }
        this.tenantRolePermissions = Collections.unmodifiableMap(frozenTenants);
        this.permissionCache = permissionCache;
    }

    private static Map<String, Set<String>> freeze(Map<String, Set<String>> source) {
        Map<String, Set<String>> copy = new LinkedHashMap<>();
        if (source != null) {
            source.forEach((role, perms) ->
                    copy.put(role, Collections.unmodifiableSet(new LinkedHashSet<>(perms == null ? Set.of() : perms))));
        }
        return Collections.unmodifiableMap(copy);
    }

    /** Permissions granted to a single role in the given tenant (override) or globally (fallback). */
    public Set<String> permissionsForRole(String role, String tenantId) {
        if (tenantId != null) {
            Map<String, Set<String>> tenantRoles = tenantRolePermissions.get(tenantId);
            if (tenantRoles != null && tenantRoles.containsKey(role)) {
                return tenantRoles.get(role);
            }
        }
        return globalRolePermissions.getOrDefault(role, Collections.emptySet());
    }

    /** The full effective permission set for the subject within the tenant (cached when enabled). */
    public Set<String> effectivePermissions(Subject subject, String tenantId) {
        if (subject == null) {
            return Collections.emptySet();
        }
        if (permissionCache == null) {
            return compute(subject, tenantId);
        }
        String key = cacheKey(subject, tenantId);
        @SuppressWarnings("unchecked")
        Set<String> cached = permissionCache.get(key, Set.class);
        if (cached != null) {
            return cached;
        }
        Set<String> computed = compute(subject, tenantId);
        permissionCache.put(key, computed);
        return computed;
    }

    public boolean isGranted(Subject subject, String permission, String tenantId) {
        return permission != null && effectivePermissions(subject, tenantId).contains(permission);
    }

    private Set<String> compute(Subject subject, String tenantId) {
        Set<String> effective = new LinkedHashSet<>(subject.getPermissions());
        for (String role : subject.getRoles()) {
            effective.addAll(permissionsForRole(role, tenantId));
        }
        return Collections.unmodifiableSet(effective);
    }

    private static String cacheKey(Subject subject, String tenantId) {
        // Deterministic key independent of role/permission ordering.
        return (tenantId == null ? "-" : tenantId)
                + "|r:" + new TreeSet<>(subject.getRoles())
                + "|p:" + new TreeSet<>(subject.getPermissions());
    }
}

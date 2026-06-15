package com.mb.fhir_security_layer.engine.rbac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.Obligation;
import com.mb.fhir_security_layer.model.RequestContext;
import com.mb.fhir_security_layer.model.Subject;
import com.mb.fhir_security_layer.spi.PermissionMapper;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Role-Based Access Control engine. Evaluates the role and permission constraints declared by the
 * enforcement point (via {@link RequestContext}) against the subject's roles and effective
 * permissions.
 *
 * <p>Constraints combine with AND across categories:
 * <ol>
 *   <li><b>Role constraint</b> — if required roles are declared, the subject must hold at least one.</li>
 *   <li><b>Permission constraint</b> — the required permissions are the explicit ones on the request,
 *       or, when none are given, the permission derived from (resource type, action) by the
 *       {@link PermissionMapper}. With {@code requireAllPermissions} the subject must hold all of
 *       them; otherwise any one suffices.</li>
 * </ol>
 *
 * <p>If neither constraint is present the engine returns {@code NOT_APPLICABLE} (RBAC has nothing to
 * enforce; ABAC and custom rules may still apply). When a permit is granted solely through a
 * {@code *_LIMITED} permission, a {@link Obligation#LIMITED_VIEW} obligation is attached so the
 * enforcement point can minimise the response — this is what lets one endpoint serve full data to a
 * CLINICIAN and redacted data to a DELEGATE.
 */
public class RbacEngine {

    public static final String DECIDER = "RBAC";

    private final PermissionRegistry permissionRegistry;
    private final PermissionMapper permissionMapper;

    public RbacEngine(PermissionRegistry permissionRegistry, PermissionMapper permissionMapper) {
        this.permissionRegistry = permissionRegistry;
        this.permissionMapper = permissionMapper;
    }

    public Decision evaluate(AuthorizationContext context) {
        Subject subject = context.getSubject();
        RequestContext request = context.getRequest();
        String tenantId = context.getTenantId();

        Set<String> requiredRoles = request.getRequiredRoles();
        Set<String> requiredPermissions = resolveRequiredPermissions(request);

        boolean hasRoleConstraint = !requiredRoles.isEmpty();
        boolean hasPermissionConstraint = !requiredPermissions.isEmpty();

        if (!hasRoleConstraint && !hasPermissionConstraint) {
            return Decision.notApplicable(DECIDER);
        }

        // 1. Role constraint
        if (hasRoleConstraint && !subject.hasAnyRole(requiredRoles)) {
            return Decision.deny(DECIDER,
                    "subject roles " + subject.getRoles() + " satisfy none of the required roles " + requiredRoles);
        }

        // 2. Permission constraint
        if (hasPermissionConstraint) {
            Set<String> effective = permissionRegistry.effectivePermissions(subject, tenantId);
            Set<String> grantedRequired = intersection(requiredPermissions, effective);

            boolean satisfied = request.isRequireAllPermissions()
                    ? grantedRequired.size() == requiredPermissions.size()
                    : !grantedRequired.isEmpty();

            if (!satisfied) {
                return Decision.deny(DECIDER,
                        "subject lacks required permission(s) " + requiredPermissions
                                + " (effective: " + effective + ")");
            }

            Decision permit = Decision.permit(DECIDER,
                    "granted via permission(s) " + grantedRequired
                            + (hasRoleConstraint ? " and role(s) " + requiredRoles : ""));
            if (impliesLimitedView(grantedRequired)) {
                permit = permit.withObligation(Obligation.of(Obligation.LIMITED_VIEW, viewScope(context)));
            }
            return permit;
        }

        // Only a role constraint, and it was satisfied.
        return Decision.permit(DECIDER, "granted via role(s) " + requiredRoles);
    }

    /** Explicit required permissions if present, else the convention-derived permission. */
    private Set<String> resolveRequiredPermissions(RequestContext request) {
        if (!request.getRequiredPermissions().isEmpty()) {
            return request.getRequiredPermissions();
        }
        return permissionMapper.requiredPermission(request.getResourceType(), request.getAction())
                .map(Set::of)
                .orElseGet(Set::of);
    }

    /** A permit is "limited" when every required permission the subject actually holds is a *_LIMITED variant. */
    private boolean impliesLimitedView(Set<String> grantedRequired) {
        if (grantedRequired.isEmpty()) {
            return false;
        }
        return grantedRequired.stream().allMatch(p -> p.endsWith("_LIMITED"));
    }

    private String viewScope(AuthorizationContext context) {
        FhirResource resource = context.getResource();
        return resource == null ? null : resource.getType();
    }

    private static Set<String> intersection(Set<String> a, Set<String> b) {
        Set<String> out = new LinkedHashSet<>(a);
        out.retainAll(b);
        return out;
    }
}

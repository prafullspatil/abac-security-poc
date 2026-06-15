package com.mb.fhir_security_layer.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declarative authorization for a method (or all methods of a type) that touches FHIR data.
 *
 * <p>The {@code FhirAccessAspect} intercepts invocations of annotated methods, builds an
 * {@code AuthorizationContext} from the current JWT-authenticated {@code Subject}, the annotation
 * metadata, and any {@code @FhirResourceId} argument, then delegates to the {@code PolicyDecisionPoint}.
 * A denial raises Spring Security's {@code AccessDeniedException}, which the framework renders as
 * {@code 403 {"status":403,"message":"Access Denied"}}.
 *
 * <h3>Examples</h3>
 * <pre>{@code
 * @FhirAccess(role = "CLINICIAN")
 * public Patient getPatient(@FhirResourceId String id) { ... }
 *
 * @FhirAccess(role = "DELEGATE", permission = "PATIENT_READ")
 * public Patient getLimited(@FhirResourceId String id) { ... }
 *
 * @FhirAccess(roles = {"CLINICIAN", "ADMIN"}, resource = "Patient", action = "UPDATE")
 * public Patient update(@FhirResourceId String id, Patient body) { ... }
 * }</pre>
 *
 * <p>All attributes are optional and combine as an AND across categories:
 * <ul>
 *   <li><b>roles</b> — the subject must hold at least one of {@link #role()} / {@link #roles()}.</li>
 *   <li><b>permissions</b> — the subject must hold the required permission(s); see
 *       {@link #requireAllPermissions()}. When neither permission nor action is given, no
 *       permission constraint is applied (a pure role check).</li>
 *   <li><b>resource + action</b> — when no explicit permission is set, the {@code PermissionMapper}
 *       derives the required permission from these (e.g. {@code Patient}+{@code READ}
 *       → {@code PATIENT_READ}).</li>
 * </ul>
 * ABAC rules (organization match, assigned-clinician, custom rules) always run in addition to the
 * RBAC constraints declared here.
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
public @interface FhirAccess {

    /** A single required role. Equivalent to a one-element {@link #roles()}. */
    String role() default "";

    /** Required roles; the subject must hold at least one of them. */
    String[] roles() default {};

    /** A single required permission. Equivalent to a one-element {@link #permissions()}. */
    String permission() default "";

    /** Required permissions. */
    String[] permissions() default {};

    /**
     * When {@code true}, the subject must hold every permission in {@link #permissions()};
     * when {@code false} (default), holding any one of them suffices.
     */
    boolean requireAllPermissions() default false;

    /** FHIR resource type guarded by this method (e.g. {@code "Patient"}). Drives permission derivation and ABAC. */
    String resource() default "";

    /** Logical action (e.g. {@code "READ"}, {@code "UPDATE"}). Parsed leniently into {@code FhirAction}. */
    String action() default "";
}

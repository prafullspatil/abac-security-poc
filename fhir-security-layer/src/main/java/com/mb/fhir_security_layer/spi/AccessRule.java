package com.mb.fhir_security_layer.spi;

import com.mb.fhir_security_layer.model.AuthorizationContext;

/**
 * Extension point for organization-specific authorization rules. Any Spring bean implementing this
 * interface is auto-discovered and consulted by the {@code PolicyDecisionPoint} for every decision —
 * no manual registration required.
 *
 * <pre>{@code
 * @Component
 * public class AfterHoursDelegateRule implements AccessRule {
 *     @Override public boolean supports(AuthorizationContext ctx) {
 *         return ctx.getSubject().hasRole(StandardRoles.DELEGATE);
 *     }
 *     @Override public boolean evaluate(AuthorizationContext ctx) {
 *         int hour = ctx.getEnvironment().getAccessTime().atZone(ZoneOffset.UTC).getHour();
 *         return hour >= 8 && hour < 18; // delegates only during business hours
 *     }
 * }
 * }</pre>
 *
 * <h3>Decision semantics (fail-secure)</h3>
 * For a context the rule {@link #supports(AuthorizationContext) supports}:
 * <ul>
 *   <li>{@code evaluate == true} contributes a PERMIT (the rule's constraint is satisfied);</li>
 *   <li>{@code evaluate == false} contributes a DENY (the constraint is violated).</li>
 * </ul>
 * Rules that do not {@code supports(...)} the context are skipped (NOT_APPLICABLE) and never block
 * unrelated requests. Under the default deny-overrides algorithm, a single violated rule denies access.
 */
public interface AccessRule {

    /**
     * Evaluate the rule. Only called when {@link #supports(AuthorizationContext)} returned {@code true}.
     *
     * @return {@code true} if the rule's constraint is satisfied (permit), {@code false} to deny
     */
    boolean evaluate(AuthorizationContext context);

    /**
     * Whether this rule has an opinion about the given context. Returning {@code false} makes the rule
     * NOT_APPLICABLE for the request. Default: applies to everything.
     */
    default boolean supports(AuthorizationContext context) {
        return true;
    }

    /** Lower values evaluate first. Mostly cosmetic under deny-overrides; useful for short-circuit logging. */
    default int getOrder() {
        return 0;
    }

    /** Stable name used in audit records and denial reasons. */
    default String getName() {
        return getClass().getSimpleName();
    }
}

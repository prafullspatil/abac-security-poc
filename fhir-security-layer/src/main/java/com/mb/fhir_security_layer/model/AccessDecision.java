package com.mb.fhir_security_layer.model;

/**
 * The three-valued outcome of evaluating a policy or rule, modelled on XACML decision semantics.
 *
 * <ul>
 *   <li>{@link #PERMIT} — the rule explicitly grants access.</li>
 *   <li>{@link #DENY} — the rule explicitly forbids access.</li>
 *   <li>{@link #NOT_APPLICABLE} — the rule has no opinion (its preconditions did not match).</li>
 * </ul>
 *
 * <p>Three-valued logic is essential: a rule that does not apply ({@code NOT_APPLICABLE}) must not be
 * confused with a rule that actively denies ({@code DENY}). The {@code PolicyDecisionPoint} combines
 * many such outcomes using a configurable algorithm (default: deny-overrides / fail-closed).
 */
public enum AccessDecision {
    PERMIT,
    DENY,
    NOT_APPLICABLE
}

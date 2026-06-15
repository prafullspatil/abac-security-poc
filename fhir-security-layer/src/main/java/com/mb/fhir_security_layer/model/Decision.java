package com.mb.fhir_security_layer.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * The immutable result of an authorization evaluation: the {@link AccessDecision outcome}, a
 * human-readable {@code reason}, the {@code decider} (rule/engine name) that produced it, and any
 * {@link Obligation obligations} the caller must honour.
 *
 * <p>Produced by individual rules, by the RBAC/ABAC engines, and ultimately by the
 * {@code PolicyDecisionPoint}. Use the static factories rather than a constructor.
 */
public final class Decision {

    private final AccessDecision decision;
    private final String reason;
    private final String decider;
    private final List<Obligation> obligations;

    private Decision(AccessDecision decision, String reason, String decider, List<Obligation> obligations) {
        this.decision = Objects.requireNonNull(decision, "decision");
        this.reason = reason == null ? "" : reason;
        this.decider = decider == null ? "unknown" : decider;
        this.obligations = obligations == null || obligations.isEmpty()
                ? Collections.emptyList()
                : List.copyOf(obligations);
    }

    public static Decision permit(String decider, String reason) {
        return new Decision(AccessDecision.PERMIT, reason, decider, null);
    }

    public static Decision deny(String decider, String reason) {
        return new Decision(AccessDecision.DENY, reason, decider, null);
    }

    public static Decision notApplicable(String decider) {
        return new Decision(AccessDecision.NOT_APPLICABLE, "rule not applicable", decider, null);
    }

    /** Returns a copy of this decision with an additional obligation attached. */
    public Decision withObligation(Obligation obligation) {
        List<Obligation> merged = new ArrayList<>(this.obligations);
        merged.add(Objects.requireNonNull(obligation, "obligation"));
        return new Decision(this.decision, this.reason, this.decider, merged);
    }

    public AccessDecision outcome() {
        return decision;
    }

    public String reason() {
        return reason;
    }

    public String decider() {
        return decider;
    }

    public List<Obligation> obligations() {
        return obligations;
    }

    public boolean isPermitted() {
        return decision == AccessDecision.PERMIT;
    }

    public boolean isDenied() {
        return decision == AccessDecision.DENY;
    }

    public boolean isNotApplicable() {
        return decision == AccessDecision.NOT_APPLICABLE;
    }

    /** True if any attached obligation matches the given type. */
    public boolean hasObligation(String type) {
        return obligations.stream().anyMatch(o -> o.type().equals(type));
    }

    @Override
    public String toString() {
        return "Decision{" + decision + ", decider='" + decider + "', reason='" + reason + "'"
                + (obligations.isEmpty() ? "" : ", obligations=" + obligations) + '}';
    }
}

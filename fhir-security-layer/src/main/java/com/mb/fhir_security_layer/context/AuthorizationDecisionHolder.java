package com.mb.fhir_security_layer.context;

import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.Obligation;

/**
 * Thread-bound holder for the {@link Decision} produced by the most recent {@code @FhirAccess}
 * enforcement on the current request thread. It lets downstream application code react to
 * <em>obligations</em> without re-running authorization — most importantly to honour
 * {@link Obligation#LIMITED_VIEW} by returning a minimised representation.
 *
 * <pre>{@code
 * if (AuthorizationDecisionHolder.hasObligation(Obligation.LIMITED_VIEW)) {
 *     return PatientView.limited(patient);
 * }
 * return PatientView.full(patient);
 * }</pre>
 *
 * <p>The {@code FhirAccessAspect} sets the decision before proceeding and clears it afterwards, so
 * the value never leaks across requests on a pooled thread.
 */
public final class AuthorizationDecisionHolder {

    private static final ThreadLocal<Decision> CURRENT = new ThreadLocal<>();

    private AuthorizationDecisionHolder() {
    }

    public static void set(Decision decision) {
        CURRENT.set(decision);
    }

    public static Decision get() {
        return CURRENT.get();
    }

    public static void clear() {
        CURRENT.remove();
    }

    /** True if the current decision carries an obligation of the given type. */
    public static boolean hasObligation(String type) {
        Decision decision = CURRENT.get();
        return decision != null && decision.hasObligation(type);
    }
}

package com.mb.fhir_security_layer.engine.abac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Attribute-Based Access Control engine. Holds the ordered set of {@link AbacRule}s (built-in rules,
 * declarative SpEL rules, and any contributed by the application) and evaluates those that
 * {@code supports} the current context.
 *
 * <p>The ABAC rules combine using deny-overrides: a single violated rule denies; otherwise, if at
 * least one applicable rule permits, the result is PERMIT; if no rule applies, the engine abstains
 * ({@code NOT_APPLICABLE}) and leaves the decision to RBAC and custom rules.
 */
public class AbacEngine {

    public static final String DECIDER = "ABAC";

    private final List<AbacRule> rules;

    public AbacEngine(List<AbacRule> rules) {
        List<AbacRule> sorted = new ArrayList<>(rules == null ? List.of() : rules);
        sorted.sort(Comparator.comparingInt(AbacRule::getOrder));
        this.rules = List.copyOf(sorted);
    }

    public List<AbacRule> getRules() {
        return rules;
    }

    public Decision evaluate(AuthorizationContext context) {
        boolean anyApplicable = false;
        boolean anyPermit = false;
        List<String> permittedBy = new ArrayList<>();

        for (AbacRule rule : rules) {
            if (!rule.supports(context)) {
                continue;
            }
            anyApplicable = true;
            Decision decision = rule.evaluate(context);
            if (decision.isDenied()) {
                // deny-overrides: first denial wins and carries the offending rule's name/reason.
                return decision;
            }
            if (decision.isPermitted()) {
                anyPermit = true;
                permittedBy.add(rule.getName());
            }
        }

        if (!anyApplicable) {
            return Decision.notApplicable(DECIDER);
        }
        if (anyPermit) {
            return Decision.permit(DECIDER, "satisfied attribute rule(s): " + permittedBy);
        }
        return Decision.notApplicable(DECIDER);
    }
}

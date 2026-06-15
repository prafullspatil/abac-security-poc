package com.mb.fhir_security_layer.engine.abac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * A declarative ABAC rule defined in configuration ({@code fhir-security.abac.rules}). The condition
 * is a Spring Expression Language (SpEL) expression evaluated against a {@link ContextRoot}, allowing
 * organizations to express attribute policies without writing code:
 *
 * <pre>{@code
 * fhir-security:
 *   abac:
 *     rules:
 *       - name: same-organization
 *         when: "subject.organization == resource.organization"
 *         effect: REQUIRE
 *         applies-to-resources: [Patient, Observation]
 *       - name: clinician-owns-patient
 *         when: "subject.userId == resource.assignedClinician"
 *         effect: REQUIRE
 *         applies-to-roles: [CLINICIAN]
 * }</pre>
 *
 * <p>The expression is compiled once at construction. Evaluation is fail-secure: a malformed or
 * erroring expression yields {@code DENY} rather than silently permitting.
 */
public class SpelAbacRule implements AbacRule {

    private static final Logger log = LoggerFactory.getLogger(SpelAbacRule.class);
    private static final ExpressionParser PARSER = new SpelExpressionParser();

    private final String name;
    private final Expression expression;
    private final RuleEffect effect;
    private final Set<String> applicableResources;
    private final Set<String> applicableRoles;
    private final int order;

    public SpelAbacRule(String name, String spel, RuleEffect effect,
                        Set<String> applicableResources, Set<String> applicableRoles, int order) {
        this.name = (name == null || name.isBlank()) ? "spel-rule" : name;
        this.expression = PARSER.parseExpression(spel);
        this.effect = effect == null ? RuleEffect.REQUIRE : effect;
        this.applicableResources = lower(applicableResources);
        this.applicableRoles = applicableRoles == null ? Set.of() : Set.copyOf(applicableRoles);
        this.order = order;
    }

    @Override
    public boolean supports(AuthorizationContext context) {
        if (!applicableResources.isEmpty()) {
            String type = context.getResource() == null ? null : context.getResource().getType();
            if (type == null || !applicableResources.contains(type.toLowerCase())) {
                return false;
            }
        }
        if (!applicableRoles.isEmpty() && !context.getSubject().hasAnyRole(applicableRoles)) {
            return false;
        }
        return true;
    }

    @Override
    public Decision evaluate(AuthorizationContext context) {
        boolean condition;
        try {
            StandardEvaluationContext evalContext = new StandardEvaluationContext(new ContextRoot(context));
            Boolean value = expression.getValue(evalContext, Boolean.class);
            condition = Boolean.TRUE.equals(value);
        } catch (RuntimeException ex) {
            log.warn("ABAC rule '{}' failed to evaluate ({}); denying (fail-secure)", name, ex.getMessage());
            return Decision.deny(name, "rule evaluation error: " + ex.getMessage());
        }
        return switch (effect) {
            case REQUIRE -> condition
                    ? Decision.permit(name, "condition satisfied")
                    : Decision.deny(name, "condition not satisfied");
            case ALLOW -> condition
                    ? Decision.permit(name, "condition satisfied")
                    : Decision.notApplicable(name);
            case DENY -> condition
                    ? Decision.deny(name, "prohibition condition matched")
                    : Decision.notApplicable(name);
        };
    }

    @Override
    public String getName() {
        return name;
    }

    @Override
    public int getOrder() {
        return order;
    }

    private static Set<String> lower(Set<String> in) {
        if (in == null || in.isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> out = new LinkedHashSet<>();
        for (String s : in) {
            if (s != null) {
                out.add(s.toLowerCase());
            }
        }
        return Collections.unmodifiableSet(out);
    }
}

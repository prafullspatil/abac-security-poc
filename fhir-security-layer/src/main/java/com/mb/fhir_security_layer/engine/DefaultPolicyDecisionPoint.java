package com.mb.fhir_security_layer.engine;

import com.mb.fhir_security_layer.audit.AuditEvent;
import com.mb.fhir_security_layer.engine.abac.AbacEngine;
import com.mb.fhir_security_layer.engine.rbac.RbacEngine;
import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.Obligation;
import com.mb.fhir_security_layer.model.RequestContext;
import com.mb.fhir_security_layer.model.StandardRoles;
import com.mb.fhir_security_layer.model.Subject;
import com.mb.fhir_security_layer.spi.AccessRule;
import com.mb.fhir_security_layer.spi.AuditLogger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Default {@link PolicyDecisionPoint} implementation.
 *
 * <p>Evaluation order for each request:
 * <ol>
 *   <li><b>Authentication gate</b> — a missing subject is denied (fail-closed).</li>
 *   <li><b>SUPER_ADMIN override</b> — if enabled, SUPER_ADMIN is permitted but the decision is still
 *       audited and flagged with an {@code ALERT} obligation.</li>
 *   <li><b>RBAC</b> — role/permission constraints.</li>
 *   <li><b>ABAC</b> — attribute rules (organization match, assigned clinician, declarative SpEL rules).</li>
 *   <li><b>Custom rules</b> — every {@link AccessRule} bean that supports the context.</li>
 *   <li><b>Combine</b> — using the configured {@link PolicyCombiningAlgorithm} (default deny-overrides).</li>
 *   <li><b>Audit</b> — exactly one {@link AuditEvent} per decision.</li>
 * </ol>
 */
public class DefaultPolicyDecisionPoint implements PolicyDecisionPoint {

    private static final Logger log = LoggerFactory.getLogger(DefaultPolicyDecisionPoint.class);
    private static final String DECIDER = "PDP";

    private final RbacEngine rbacEngine;
    private final AbacEngine abacEngine;
    private final List<AccessRule> customRules;
    private final AuditLogger auditLogger;
    private final boolean superAdminOverride;
    private final PolicyCombiningAlgorithm combiningAlgorithm;

    public DefaultPolicyDecisionPoint(RbacEngine rbacEngine,
                                      AbacEngine abacEngine,
                                      List<AccessRule> customRules,
                                      AuditLogger auditLogger,
                                      boolean superAdminOverride,
                                      PolicyCombiningAlgorithm combiningAlgorithm) {
        this.rbacEngine = rbacEngine;
        this.abacEngine = abacEngine;
        List<AccessRule> sorted = new ArrayList<>(customRules == null ? List.of() : customRules);
        sorted.sort(Comparator.comparingInt(AccessRule::getOrder));
        this.customRules = List.copyOf(sorted);
        this.auditLogger = auditLogger;
        this.superAdminOverride = superAdminOverride;
        this.combiningAlgorithm = combiningAlgorithm == null
                ? PolicyCombiningAlgorithm.DENY_OVERRIDES : combiningAlgorithm;
    }

    @Override
    public Decision decide(AuthorizationContext context) {
        Decision decision = evaluate(context);
        audit(context, decision);
        if (log.isDebugEnabled()) {
            log.debug("Authorization {} for {} -> {} ({})",
                    decision.outcome(), context.getRequest(), decision.decider(), decision.reason());
        }
        return decision;
    }

    private Decision evaluate(AuthorizationContext context) {
        Subject subject = context.getSubject();

        // 1. Authentication gate — fail closed.
        if (subject == null || subject.getUserId() == null) {
            return Decision.deny(DECIDER, "no authenticated subject");
        }

        // 2. SUPER_ADMIN override (still audited; flagged for monitoring).
        if (superAdminOverride && subject.hasRole(StandardRoles.SUPER_ADMIN)) {
            return Decision.permit("super-admin-override", "SUPER_ADMIN policy override")
                    .withObligation(Obligation.of(Obligation.ALERT, "super-admin-override"));
        }

        // 3–5. Gather decisions from each engine and custom rules.
        List<Decision> decisions = new ArrayList<>();
        decisions.add(rbacEngine.evaluate(context));
        decisions.add(abacEngine.evaluate(context));
        for (AccessRule rule : customRules) {
            if (rule.supports(context)) {
                boolean ok = safeEvaluate(rule, context);
                decisions.add(ok
                        ? Decision.permit(rule.getName(), "custom rule satisfied")
                        : Decision.deny(rule.getName(), "custom rule not satisfied"));
            }
        }

        // 6. Combine.
        return combine(decisions);
    }

    private boolean safeEvaluate(AccessRule rule, AuthorizationContext context) {
        try {
            return rule.evaluate(context);
        } catch (RuntimeException ex) {
            log.warn("Custom AccessRule '{}' threw {}; treating as deny (fail-secure)",
                    rule.getName(), ex.toString());
            return false;
        }
    }

    private Decision combine(List<Decision> decisions) {
        Decision firstDeny = decisions.stream().filter(Decision::isDenied).findFirst().orElse(null);
        List<Decision> permits = decisions.stream().filter(Decision::isPermitted).toList();

        if (combiningAlgorithm == PolicyCombiningAlgorithm.PERMIT_OVERRIDES) {
            if (!permits.isEmpty()) {
                return mergePermits(permits);
            }
            if (firstDeny != null) {
                return firstDeny;
            }
            return Decision.deny(DECIDER, "no applicable grant (default deny)");
        }

        // DENY_OVERRIDES (default, fail-secure)
        if (firstDeny != null) {
            return firstDeny;
        }
        if (permits.isEmpty()) {
            return Decision.deny(DECIDER, "no applicable grant (default deny)");
        }
        return mergePermits(permits);
    }

    /** Aggregate a set of PERMITs into one, propagating every obligation (e.g. LIMITED_VIEW). */
    private Decision mergePermits(List<Decision> permits) {
        List<String> deciders = permits.stream().map(Decision::decider).toList();
        Decision merged = Decision.permit(DECIDER, "granted by " + deciders);
        for (Decision p : permits) {
            for (Obligation obligation : p.obligations()) {
                merged = merged.withObligation(obligation);
            }
        }
        return merged;
    }

    private void audit(AuthorizationContext context, Decision decision) {
        if (auditLogger == null) {
            return;
        }
        Subject subject = context.getSubject();
        FhirResource resource = context.getResource();
        RequestContext request = context.getRequest();
        try {
            AuditEvent event = AuditEvent.builder()
                    .userId(subject == null ? null : subject.getUserId())
                    .organization(subject == null ? null : subject.getOrganization())
                    .tenant(context.getTenantId())
                    .resourceType(resource == null ? null : resource.getType())
                    .resourceId(resource == null ? null : resource.getId())
                    .action(request == null ? null : request.getAction())
                    .decision(decision.outcome())
                    .reason(decision.reason())
                    .decider(decision.decider())
                    .endpoint(request == null ? null : request.getEndpoint())
                    .build();
            auditLogger.log(event);
        } catch (RuntimeException ex) {
            // Auditing must never break the request path, but a failure to audit is itself notable.
            log.error("Failed to write authorization audit event", ex);
        }
    }
}

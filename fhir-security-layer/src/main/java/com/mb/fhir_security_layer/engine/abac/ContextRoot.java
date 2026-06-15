package com.mb.fhir_security_layer.engine.abac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.EnvironmentContext;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.RequestContext;
import com.mb.fhir_security_layer.model.Subject;

import java.time.Instant;

/**
 * Root object exposed to SpEL when evaluating {@link SpelAbacRule declarative ABAC rules}. It makes
 * the four attribute categories addressable by short, stable names so that configuration can read
 * naturally, e.g.:
 *
 * <pre>{@code
 * subject.organization == resource.organization
 * subject.role == 'CLINICIAN' and resource.assignedClinician == subject.userId
 * environment.accessTime.atZone(T(java.time.ZoneOffset).UTC).hour >= 8
 * }</pre>
 *
 * <p>{@code subject.role} is provided as a convenience that returns the subject's first role; use
 * {@code subject.roles.contains('X')} for multi-role checks.
 */
public class ContextRoot {

    private final AuthorizationContext context;

    public ContextRoot(AuthorizationContext context) {
        this.context = context;
    }

    public Subject getSubject() {
        return context.getSubject();
    }

    public FhirResource getResource() {
        return context.getResource();
    }

    public RequestContext getRequest() {
        return context.getRequest();
    }

    public EnvironmentContext getEnvironment() {
        return context.getEnvironment();
    }

    public String getTenant() {
        return context.getTenantId();
    }

    public Instant getNow() {
        return context.getEnvironment().getAccessTime();
    }
}

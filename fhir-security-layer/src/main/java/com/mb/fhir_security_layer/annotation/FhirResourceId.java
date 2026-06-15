package com.mb.fhir_security_layer.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method parameter as the id (or {@code Type/id} reference) of the FHIR resource being
 * accessed. The {@code FhirAccessAspect} reads this argument at runtime and uses it — together with
 * the {@code FhirResourceResolver} — to load resource attributes (assigned clinician, owning
 * organization, ...) so ABAC rules can evaluate relationship-based access.
 *
 * <pre>{@code
 * @FhirAccess(role = "CLINICIAN", resource = "Patient", action = "READ")
 * public Patient getPatient(@FhirResourceId String patientId) { ... }
 * }</pre>
 *
 * <p>The argument value may be a bare id ({@code "100"}) or a relative reference ({@code "Patient/100"});
 * the latter overrides the resource type. {@code null}/blank values are treated as "no specific target".
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface FhirResourceId {
}

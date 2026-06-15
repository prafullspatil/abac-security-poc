package com.mb.fhir_security_layer.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method parameter that carries the FHIR resource type at runtime, for generic endpoints that
 * handle many resource types (e.g. {@code read(@FhirResourceType String type, @FhirResourceId String id)}).
 * When present it overrides the static {@code resource} attribute of {@link FhirAccess}.
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface FhirResourceType {
}

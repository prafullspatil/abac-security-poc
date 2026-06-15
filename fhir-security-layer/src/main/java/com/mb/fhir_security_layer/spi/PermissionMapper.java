package com.mb.fhir_security_layer.spi;

import com.mb.fhir_security_layer.model.FhirAction;

import java.util.Optional;

/**
 * Derives the fine-grained permission required to perform an {@link FhirAction action} on a FHIR
 * resource type, when an {@code @FhirAccess} annotation (or interceptor mapping) does not state an
 * explicit permission.
 *
 * <p>The default implementation applies the convention {@code <TYPE>_<ACTION>} — e.g.
 * {@code Patient}+{@code READ} → {@code PATIENT_READ}, {@code Observation}+{@code SEARCH}
 * → {@code OBSERVATION_SEARCH}. Override to plug in a custom permission taxonomy or per-tenant
 * mapping.
 */
public interface PermissionMapper {

    /**
     * @return the required permission name, or empty if the (type, action) pair does not map to a
     *         permission (in which case only role-level RBAC and ABAC apply)
     */
    Optional<String> requiredPermission(String resourceType, FhirAction action);
}

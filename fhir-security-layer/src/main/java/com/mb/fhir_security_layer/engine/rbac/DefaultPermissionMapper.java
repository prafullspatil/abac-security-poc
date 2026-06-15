package com.mb.fhir_security_layer.engine.rbac;

import com.mb.fhir_security_layer.model.FhirAction;
import com.mb.fhir_security_layer.spi.PermissionMapper;

import java.util.Optional;

/**
 * Convention-based {@link PermissionMapper}: maps a (resource type, action) pair to a permission of
 * the form {@code <TYPE>_<ACTION>}.
 *
 * <ul>
 *   <li>{@code Patient} + {@code READ}/{@code VREAD}/{@code HISTORY} → {@code PATIENT_READ}</li>
 *   <li>{@code Patient} + {@code SEARCH} → {@code PATIENT_SEARCH}</li>
 *   <li>{@code Patient} + {@code UPDATE}/{@code PATCH} → {@code PATIENT_UPDATE}</li>
 *   <li>{@code Patient} + {@code CREATE} → {@code PATIENT_CREATE}</li>
 *   <li>{@code Patient} + {@code DELETE} → {@code PATIENT_DELETE}</li>
 *   <li>{@code Observation} + {@code READ} → {@code OBSERVATION_READ}</li>
 * </ul>
 */
public class DefaultPermissionMapper implements PermissionMapper {

    @Override
    public Optional<String> requiredPermission(String resourceType, FhirAction action) {
        if (resourceType == null || resourceType.isBlank() || action == null) {
            return Optional.empty();
        }
        String verb = switch (action) {
            case READ, VREAD, HISTORY -> "READ";
            case SEARCH -> "SEARCH";
            case CREATE -> "CREATE";
            case UPDATE, PATCH -> "UPDATE";
            case DELETE -> "DELETE";
            case OPERATION, UNKNOWN -> null;
        };
        if (verb == null) {
            return Optional.empty();
        }
        return Optional.of(resourceType.toUpperCase() + "_" + verb);
    }
}

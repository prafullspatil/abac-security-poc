package com.mb.fhir_security_layer.exception;

/**
 * Base unchecked exception for configuration/runtime faults raised by the FHIR security layer
 * (e.g. an invalid policy). Authorization <em>denials</em> are signalled separately via
 * {@link FhirAccessDeniedException}.
 */
public class FhirSecurityException extends RuntimeException {

    public FhirSecurityException(String message) {
        super(message);
    }

    public FhirSecurityException(String message, Throwable cause) {
        super(message, cause);
    }
}

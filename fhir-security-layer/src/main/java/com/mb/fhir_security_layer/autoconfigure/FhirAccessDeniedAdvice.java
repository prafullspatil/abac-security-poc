package com.mb.fhir_security_layer.autoconfigure;

import com.mb.fhir_security_layer.exception.FhirAccessDeniedException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Renders authorization denials thrown during MVC handling (by the {@code FhirAccessAspect}) as the
 * documented JSON body:
 * <pre>{@code { "status": 403, "message": "Access Denied" }}</pre>
 *
 * <p>Denials that occur in the security filter chain (e.g. an authenticated-but-forbidden request that
 * never reaches a controller) are rendered identically by the filter chain's {@code AccessDeniedHandler};
 * unauthenticated requests get a {@code 401} from the {@code AuthenticationEntryPoint}.
 */
@RestControllerAdvice
public class FhirAccessDeniedAdvice {

    private final String accessDeniedMessage;

    public FhirAccessDeniedAdvice(FhirSecurityProperties properties) {
        this.accessDeniedMessage = properties.getWeb().getAccessDeniedMessage();
    }

    @ExceptionHandler({FhirAccessDeniedException.class, AccessDeniedException.class})
    public ResponseEntity<Map<String, Object>> handleAccessDenied(AccessDeniedException ex) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", HttpStatus.FORBIDDEN.value());
        body.put("message", accessDeniedMessage);
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(body);
    }
}

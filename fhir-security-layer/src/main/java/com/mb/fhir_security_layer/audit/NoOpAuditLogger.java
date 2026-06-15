package com.mb.fhir_security_layer.audit;

import com.mb.fhir_security_layer.spi.AuditLogger;

/**
 * Audit sink that discards events. Wired only when auditing is explicitly disabled
 * ({@code fhir-security.audit.enabled=false}); the default is the {@link Slf4jAuditLogger}.
 */
public class NoOpAuditLogger implements AuditLogger {

    @Override
    public void log(AuditEvent event) {
        // intentionally no-op
    }
}

package com.mb.fhir_security_layer.audit;

import com.mb.fhir_security_layer.spi.AuditLogger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Default {@link AuditLogger} that writes each event as a single structured JSON line to a dedicated
 * SLF4J logger ({@code fhir.security.audit}). Permits log at INFO, denials at WARN, so that a log
 * pipeline can route or alert on denials independently. Pin the {@code fhir.security.audit} logger to
 * a separate, append-only file/appender for compliance retention.
 */
public class Slf4jAuditLogger implements AuditLogger {

    private static final Logger AUDIT = LoggerFactory.getLogger("fhir.security.audit");

    @Override
    public void log(AuditEvent event) {
        String json = event.toJson();
        if (event.getDecision() != null && "DENIED".equals(event.decisionLabel())) {
            AUDIT.warn("{}", json);
        } else {
            AUDIT.info("{}", json);
        }
    }
}

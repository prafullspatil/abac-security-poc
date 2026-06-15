package com.mb.fhir_security_layer.spi;

import com.mb.fhir_security_layer.audit.AuditEvent;

/**
 * Sink for authorization audit records. The {@code PolicyDecisionPoint} emits one {@link AuditEvent}
 * per decision (permit and deny alike).
 *
 * <p>The framework ships {@code Slf4jAuditLogger}, which writes a structured JSON line. Production
 * deployments typically supply their own {@code @Component} that forwards events to an append-only
 * store, Kafka topic, or SIEM — overriding the default automatically.
 */
public interface AuditLogger {

    void log(AuditEvent event);
}

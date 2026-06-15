package com.mb.fhir_security_layer.audit;

import com.mb.fhir_security_layer.model.AccessDecision;
import com.mb.fhir_security_layer.model.FhirAction;

import java.time.Instant;

/**
 * An immutable record of a single authorization decision, suitable for security audit and compliance
 * (HIPAA access logging). Emitted by the {@code PolicyDecisionPoint} for every permit and deny.
 *
 * <p>{@link #toJson()} renders a stable, dependency-free JSON line (the library deliberately avoids
 * coupling to a specific Jackson major version). The shape matches the documented audit example:
 * <pre>{@code {"user":"123","resource":"Patient/100","action":"READ","decision":"ALLOWED", ...}}</pre>
 */
public final class AuditEvent {

    private final Instant timestamp;
    private final String userId;
    private final String organization;
    private final String tenant;
    private final String resourceType;
    private final String resourceId;
    private final FhirAction action;
    private final AccessDecision decision;
    private final String reason;
    private final String decider;
    private final String endpoint;

    private AuditEvent(Builder b) {
        this.timestamp = b.timestamp == null ? Instant.now() : b.timestamp;
        this.userId = b.userId;
        this.organization = b.organization;
        this.tenant = b.tenant;
        this.resourceType = b.resourceType;
        this.resourceId = b.resourceId;
        this.action = b.action;
        this.decision = b.decision;
        this.reason = b.reason;
        this.decider = b.decider;
        this.endpoint = b.endpoint;
    }

    public static Builder builder() {
        return new Builder();
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public String getUserId() {
        return userId;
    }

    public String getOrganization() {
        return organization;
    }

    public String getTenant() {
        return tenant;
    }

    public String getResourceType() {
        return resourceType;
    }

    public String getResourceId() {
        return resourceId;
    }

    public FhirAction getAction() {
        return action;
    }

    public AccessDecision getDecision() {
        return decision;
    }

    public String getReason() {
        return reason;
    }

    public String getDecider() {
        return decider;
    }

    public String getEndpoint() {
        return endpoint;
    }

    /** {@code Type/id} reference, or just the type, or {@code "-"} when neither is known. */
    public String resourceReference() {
        if (resourceType != null && resourceId != null) {
            return resourceType + "/" + resourceId;
        }
        if (resourceType != null) {
            return resourceType;
        }
        return "-";
    }

    /** Human-facing decision label: PERMIT → ALLOWED, DENY → DENIED. */
    public String decisionLabel() {
        if (decision == AccessDecision.PERMIT) {
            return "ALLOWED";
        }
        if (decision == AccessDecision.DENY) {
            return "DENIED";
        }
        return "NOT_APPLICABLE";
    }

    /** Renders a single-line JSON object with proper escaping; null fields are omitted. */
    public String toJson() {
        StringBuilder sb = new StringBuilder(192);
        sb.append('{');
        boolean[] first = {true};
        appendString(sb, first, "timestamp", timestamp == null ? null : timestamp.toString());
        appendString(sb, first, "user", userId);
        appendString(sb, first, "resource", resourceReference());
        appendString(sb, first, "action", action == null ? null : action.name());
        appendString(sb, first, "decision", decisionLabel());
        appendString(sb, first, "organization", organization);
        appendString(sb, first, "tenant", tenant);
        appendString(sb, first, "decider", decider);
        appendString(sb, first, "reason", reason);
        appendString(sb, first, "endpoint", endpoint);
        sb.append('}');
        return sb.toString();
    }

    private static void appendString(StringBuilder sb, boolean[] first, String key, String value) {
        if (value == null) {
            return;
        }
        if (!first[0]) {
            sb.append(',');
        }
        first[0] = false;
        sb.append('"').append(key).append("\":\"").append(escape(value)).append('"');
    }

    private static String escape(String s) {
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    @Override
    public String toString() {
        return toJson();
    }

    public static final class Builder {
        private Instant timestamp;
        private String userId;
        private String organization;
        private String tenant;
        private String resourceType;
        private String resourceId;
        private FhirAction action;
        private AccessDecision decision;
        private String reason;
        private String decider;
        private String endpoint;

        public Builder timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        public Builder userId(String userId) {
            this.userId = userId;
            return this;
        }

        public Builder organization(String organization) {
            this.organization = organization;
            return this;
        }

        public Builder tenant(String tenant) {
            this.tenant = tenant;
            return this;
        }

        public Builder resourceType(String resourceType) {
            this.resourceType = resourceType;
            return this;
        }

        public Builder resourceId(String resourceId) {
            this.resourceId = resourceId;
            return this;
        }

        public Builder action(FhirAction action) {
            this.action = action;
            return this;
        }

        public Builder decision(AccessDecision decision) {
            this.decision = decision;
            return this;
        }

        public Builder reason(String reason) {
            this.reason = reason;
            return this;
        }

        public Builder decider(String decider) {
            this.decider = decider;
            return this;
        }

        public Builder endpoint(String endpoint) {
            this.endpoint = endpoint;
            return this;
        }

        public AuditEvent build() {
            return new AuditEvent(this);
        }
    }
}

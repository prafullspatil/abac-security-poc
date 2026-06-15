package com.mb.fhir_security_layer.model;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Ambient context for an authorization decision (the "when/where"): the time of access, the runtime
 * environment, and arbitrary contextual metadata. Consumed by time-of-day rules, break-glass rules,
 * and any custom {@code AccessRule} that depends on request-independent state.
 */
public final class EnvironmentContext {

    private final Instant accessTime;
    private final String environment;
    private final Map<String, Object> attributes;

    private EnvironmentContext(Builder b) {
        this.accessTime = b.accessTime == null ? Instant.now() : b.accessTime;
        this.environment = b.environment;
        this.attributes = Collections.unmodifiableMap(new LinkedHashMap<>(b.attributes));
    }

    public static Builder builder() {
        return new Builder();
    }

    /** An environment captured at the current instant. */
    public static EnvironmentContext now(String environment) {
        return builder().accessTime(Instant.now()).environment(environment).build();
    }

    public Instant getAccessTime() {
        return accessTime;
    }

    public String getEnvironment() {
        return environment;
    }

    public Map<String, Object> getAttributes() {
        return attributes;
    }

    public Object getAttribute(String key) {
        return attributes.get(key);
    }

    public static final class Builder {
        private Instant accessTime;
        private String environment;
        private final Map<String, Object> attributes = new LinkedHashMap<>();

        public Builder accessTime(Instant accessTime) {
            this.accessTime = accessTime;
            return this;
        }

        public Builder environment(String environment) {
            this.environment = environment;
            return this;
        }

        public Builder attribute(String key, Object value) {
            if (key != null) {
                this.attributes.put(key, value);
            }
            return this;
        }

        public EnvironmentContext build() {
            return new EnvironmentContext(this);
        }
    }
}

package com.mb.fhir_security_layer.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The FHIR resource being accessed (the "what"): its type ({@code Patient}, {@code Observation}, ...),
 * optional id, and a bag of attributes used by ABAC rules (assigned clinician, owning organization,
 * facility, region, classification level, ...).
 *
 * <p>Resource attributes are frequently not known at the moment a request is intercepted — only the
 * id is. A {@code FhirResourceResolver} (a PIP) loads them on demand, after which the enforcement
 * point replaces the partial resource on the {@link AuthorizationContext}. Well-known attribute keys
 * are provided as constants so built-in rules and resolvers agree on naming.
 */
public final class FhirResource {

    public static final String ATTR_ASSIGNED_CLINICIAN = "assignedClinician";
    public static final String ATTR_ORGANIZATION = "organization";
    public static final String ATTR_FACILITY = "facility";
    public static final String ATTR_REGION = "region";
    public static final String ATTR_STATE = "state";
    public static final String ATTR_CLASSIFICATION = "classification";

    private final String type;
    private final String id;
    private final Map<String, Object> attributes;

    private FhirResource(Builder b) {
        this.type = b.type;
        this.id = b.id;
        this.attributes = Collections.unmodifiableMap(new LinkedHashMap<>(b.attributes));
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Convenience for a resource known only by type + id (attributes resolved later). */
    public static FhirResource of(String type, String id) {
        return builder().type(type).id(id).build();
    }

    public String getType() {
        return type;
    }

    public String getId() {
        return id;
    }

    public Map<String, Object> getAttributes() {
        return attributes;
    }

    public Object getAttribute(String key) {
        return attributes.get(key);
    }

    public String getAttributeAsString(String key) {
        Object v = attributes.get(key);
        return v == null ? null : String.valueOf(v);
    }

    public String getAssignedClinician() {
        return getAttributeAsString(ATTR_ASSIGNED_CLINICIAN);
    }

    public String getOrganization() {
        return getAttributeAsString(ATTR_ORGANIZATION);
    }

    public String getFacility() {
        return getAttributeAsString(ATTR_FACILITY);
    }

    /** True when no type/id is known (e.g. a search with no specific target). */
    public boolean isEmpty() {
        return (type == null || type.isBlank()) && (id == null || id.isBlank());
    }

    @Override
    public String toString() {
        String ref = (type == null ? "?" : type) + "/" + (id == null ? "*" : id);
        return "FhirResource{" + ref + (attributes.isEmpty() ? "" : ", attributes=" + attributes) + '}';
    }

    public static final class Builder {
        private String type;
        private String id;
        private final Map<String, Object> attributes = new LinkedHashMap<>();

        public Builder type(String type) {
            this.type = type;
            return this;
        }

        public Builder id(String id) {
            this.id = id;
            return this;
        }

        public Builder attribute(String key, Object value) {
            if (key != null) {
                this.attributes.put(key, value);
            }
            return this;
        }

        public Builder attributes(Map<String, ?> values) {
            if (values != null) {
                values.forEach(this.attributes::put);
            }
            return this;
        }

        public Builder assignedClinician(String userId) {
            return attribute(ATTR_ASSIGNED_CLINICIAN, userId);
        }

        public Builder organization(String organization) {
            return attribute(ATTR_ORGANIZATION, organization);
        }

        public Builder facility(String facility) {
            return attribute(ATTR_FACILITY, facility);
        }

        public FhirResource build() {
            return new FhirResource(this);
        }
    }
}

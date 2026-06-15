package com.mb.fhir_security_layer.cache;

/**
 * Names of the caches used by the framework when {@code fhir-security.cache.enabled=true}. Kept as
 * constants so the auto-configuration and the engines agree, and so applications can target the same
 * caches when supplying their own {@code CacheManager} (Caffeine, Redis, ...).
 */
public final class CacheNames {

    /** Effective role → permission sets, keyed by tenant + roles + direct permissions. */
    public static final String PERMISSIONS = "fhirSecurityPermissions";

    /** Reserved for short-TTL decision caching (opt-in; security-sensitive). */
    public static final String DECISIONS = "fhirSecurityDecisions";

    private CacheNames() {
    }
}

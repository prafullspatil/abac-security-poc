package com.mb.fhir_security_layer.context;

/**
 * Thread-bound holder for the resolved tenant id of the current request. Populated by the enforcement
 * points (AOP aspect / HAPI interceptor) so that downstream code — repositories, logging MDC,
 * data-source routing — can read the active tenant without re-resolving it.
 */
public final class TenantContextHolder {

    private static final ThreadLocal<String> CURRENT = new ThreadLocal<>();

    private TenantContextHolder() {
    }

    public static void set(String tenantId) {
        CURRENT.set(tenantId);
    }

    public static String get() {
        return CURRENT.get();
    }

    public static void clear() {
        CURRENT.remove();
    }
}

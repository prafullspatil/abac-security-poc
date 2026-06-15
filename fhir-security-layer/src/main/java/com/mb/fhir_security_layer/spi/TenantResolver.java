package com.mb.fhir_security_layer.spi;

import com.mb.fhir_security_layer.model.Subject;
import org.springframework.security.core.Authentication;

/**
 * Resolves the tenant (organization) that a request belongs to, so the {@code PolicyDecisionPoint}
 * can select tenant-scoped policy (role/permission overrides, ABAC rules, strict-mode).
 *
 * <p>The default implementation uses the subject's {@code organization} claim. Multi-tenant
 * deployments that route by host header, path prefix, or a dedicated {@code tenant} claim can supply
 * a custom {@code @Component}.
 */
public interface TenantResolver {

    /**
     * @param subject        the resolved subject (never {@code null})
     * @param authentication the current authentication (may be {@code null})
     * @return the tenant id, or {@code null} if the request is not tenant-scoped
     */
    String resolveTenant(Subject subject, Authentication authentication);
}

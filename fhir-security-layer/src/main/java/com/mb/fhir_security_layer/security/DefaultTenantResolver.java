package com.mb.fhir_security_layer.security;

import com.mb.fhir_security_layer.model.Subject;
import com.mb.fhir_security_layer.spi.TenantResolver;
import org.springframework.security.core.Authentication;

/**
 * Default {@link TenantResolver}: the tenant is the subject's {@code organization}. Suitable for the
 * common case where every user belongs to exactly one organization carried as a JWT claim. Replace
 * with a custom bean to resolve tenants from a host header, path prefix, or dedicated {@code tenant}
 * claim.
 */
public class DefaultTenantResolver implements TenantResolver {

    @Override
    public String resolveTenant(Subject subject, Authentication authentication) {
        return subject == null ? null : subject.getOrganization();
    }
}

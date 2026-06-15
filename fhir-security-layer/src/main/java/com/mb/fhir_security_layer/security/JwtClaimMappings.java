package com.mb.fhir_security_layer.security;

/**
 * Names of the JWT claims that carry authorization attributes, plus the prefix used when exposing
 * roles as Spring Security authorities. Bound from {@code fhir-security.jwt.*}.
 *
 * <p>Defaults match the documented token shape ({@code sub}, {@code role}/{@code roles},
 * {@code organization}, {@code department}, ...). Both a singular {@code role} string and a plural
 * {@code roles} array are understood by the resolver regardless of which name is configured.
 */
public record JwtClaimMappings(
        String userIdClaim,
        String rolesClaim,
        String permissionsClaim,
        String organizationClaim,
        String departmentClaim,
        String specialtyClaim,
        String stateClaim,
        String regionClaim,
        String authorityPrefix) {

    public static JwtClaimMappings defaults() {
        return new JwtClaimMappings(
                "sub", "roles", "permissions",
                "organization", "department", "specialty", "state", "region",
                "ROLE_");
    }
}

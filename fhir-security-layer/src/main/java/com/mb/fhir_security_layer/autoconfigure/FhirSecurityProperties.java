package com.mb.fhir_security_layer.autoconfigure;

import com.mb.fhir_security_layer.engine.PolicyCombiningAlgorithm;
import com.mb.fhir_security_layer.engine.abac.RuleEffect;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Strongly-typed binding of the {@code fhir-security.*} configuration tree — the Policy Administration
 * Point (PAP). Defines roles and their permissions, per-organization (tenant) overrides and
 * strict-mode, ABAC rules, JWT claim mappings, audit, caching, and web/security behaviour.
 *
 * <pre>{@code
 * fhir-security:
 *   enabled: true
 *   super-admin-override: true
 *   combining-algorithm: DENY_OVERRIDES
 *   roles:
 *     CLINICIAN:   { permissions: [PATIENT_READ, PATIENT_UPDATE, OBSERVATION_READ, ENCOUNTER_READ] }
 *     DELEGATE:    { permissions: [PATIENT_READ_LIMITED] }
 *     OPERATIONS:  { permissions: [ADMIN_ACCESS] }
 *   organizations:
 *     hospital-a:  { strict-mode: true }
 *     hospital-b:  { strict-mode: false }
 *   abac:
 *     same-organization: true
 *     assigned-clinician: true
 *     rules:
 *       - { name: same-state, when: "subject.state == resource.attributes['state']", effect: REQUIRE, applies-to-roles: [STATE_BOARD] }
 *   jwt:    { secret: "${JWT_SECRET}", roles-claim: roles, organization-claim: organization }
 *   audit:  { enabled: true }
 *   cache:  { enabled: false }
 *   web:    { public-paths: [/actuator/health/**] }
 * }</pre>
 */
@ConfigurationProperties(prefix = "fhir-security")
public class FhirSecurityProperties {

    /** Master switch. When false, no framework beans are registered. */
    private boolean enabled = true;

    /** When true, SUPER_ADMIN is permitted regardless of other rules (still audited). */
    private boolean superAdminOverride = true;

    /** How RBAC/ABAC/custom decisions are combined. */
    private PolicyCombiningAlgorithm combiningAlgorithm = PolicyCombiningAlgorithm.DENY_OVERRIDES;

    /** Logical environment name surfaced to rules via the environment context. */
    private String environment = "default";

    /** Global role → permission catalogue. */
    private Map<String, RoleConfig> roles = new LinkedHashMap<>();

    /** Per-organization (tenant) policy overrides. */
    private Map<String, OrganizationConfig> organizations = new LinkedHashMap<>();

    private Abac abac = new Abac();
    private Jwt jwt = new Jwt();
    private Audit audit = new Audit();
    private Cache cache = new Cache();
    private Web web = new Web();

    // ---- getters / setters ----

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isSuperAdminOverride() {
        return superAdminOverride;
    }

    public void setSuperAdminOverride(boolean superAdminOverride) {
        this.superAdminOverride = superAdminOverride;
    }

    public PolicyCombiningAlgorithm getCombiningAlgorithm() {
        return combiningAlgorithm;
    }

    public void setCombiningAlgorithm(PolicyCombiningAlgorithm combiningAlgorithm) {
        this.combiningAlgorithm = combiningAlgorithm;
    }

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public Map<String, RoleConfig> getRoles() {
        return roles;
    }

    public void setRoles(Map<String, RoleConfig> roles) {
        this.roles = roles;
    }

    public Map<String, OrganizationConfig> getOrganizations() {
        return organizations;
    }

    public void setOrganizations(Map<String, OrganizationConfig> organizations) {
        this.organizations = organizations;
    }

    public Abac getAbac() {
        return abac;
    }

    public void setAbac(Abac abac) {
        this.abac = abac;
    }

    public Jwt getJwt() {
        return jwt;
    }

    public void setJwt(Jwt jwt) {
        this.jwt = jwt;
    }

    public Audit getAudit() {
        return audit;
    }

    public void setAudit(Audit audit) {
        this.audit = audit;
    }

    public Cache getCache() {
        return cache;
    }

    public void setCache(Cache cache) {
        this.cache = cache;
    }

    public Web getWeb() {
        return web;
    }

    public void setWeb(Web web) {
        this.web = web;
    }

    // ---- nested config types ----

    /** Permissions granted to a role. */
    public static class RoleConfig {
        private List<String> permissions = new ArrayList<>();

        public List<String> getPermissions() {
            return permissions;
        }

        public void setPermissions(List<String> permissions) {
            this.permissions = permissions;
        }
    }

    /** Per-organization overrides: strict-mode plus optional role → permission overrides. */
    public static class OrganizationConfig {
        private boolean strictMode = true;
        private Map<String, RoleConfig> roles = new LinkedHashMap<>();

        public boolean isStrictMode() {
            return strictMode;
        }

        public void setStrictMode(boolean strictMode) {
            this.strictMode = strictMode;
        }

        public Map<String, RoleConfig> getRoles() {
            return roles;
        }

        public void setRoles(Map<String, RoleConfig> roles) {
            this.roles = roles;
        }
    }

    /** ABAC configuration: toggles for built-in rules plus declarative SpEL rules. */
    public static class Abac {
        private boolean sameOrganization = true;
        private boolean assignedClinician = true;
        private List<RuleConfig> rules = new ArrayList<>();

        public boolean isSameOrganization() {
            return sameOrganization;
        }

        public void setSameOrganization(boolean sameOrganization) {
            this.sameOrganization = sameOrganization;
        }

        public boolean isAssignedClinician() {
            return assignedClinician;
        }

        public void setAssignedClinician(boolean assignedClinician) {
            this.assignedClinician = assignedClinician;
        }

        public List<RuleConfig> getRules() {
            return rules;
        }

        public void setRules(List<RuleConfig> rules) {
            this.rules = rules;
        }
    }

    /** A declarative ABAC rule (SpEL condition + effect + applicability scoping). */
    public static class RuleConfig {
        private String name;
        private String when;
        private RuleEffect effect = RuleEffect.REQUIRE;
        private List<String> appliesToResources = new ArrayList<>();
        private List<String> appliesToRoles = new ArrayList<>();
        private int order = 100;

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getWhen() {
            return when;
        }

        public void setWhen(String when) {
            this.when = when;
        }

        public RuleEffect getEffect() {
            return effect;
        }

        public void setEffect(RuleEffect effect) {
            this.effect = effect;
        }

        public List<String> getAppliesToResources() {
            return appliesToResources;
        }

        public void setAppliesToResources(List<String> appliesToResources) {
            this.appliesToResources = appliesToResources;
        }

        public List<String> getAppliesToRoles() {
            return appliesToRoles;
        }

        public void setAppliesToRoles(List<String> appliesToRoles) {
            this.appliesToRoles = appliesToRoles;
        }

        public int getOrder() {
            return order;
        }

        public void setOrder(int order) {
            this.order = order;
        }
    }

    /** JWT claim mapping. */
    public static class Jwt {
        /** Symmetric HS256 secret for local/dev token validation (>= 32 chars). Omit when using an IdP/JWKS. */
        private String secret;
        private String userIdClaim = "sub";
        private String rolesClaim = "roles";
        private String permissionsClaim = "permissions";
        private String organizationClaim = "organization";
        private String departmentClaim = "department";
        private String specialtyClaim = "specialty";
        private String stateClaim = "state";
        private String regionClaim = "region";
        private String authorityPrefix = "ROLE_";

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        public String getUserIdClaim() {
            return userIdClaim;
        }

        public void setUserIdClaim(String userIdClaim) {
            this.userIdClaim = userIdClaim;
        }

        public String getRolesClaim() {
            return rolesClaim;
        }

        public void setRolesClaim(String rolesClaim) {
            this.rolesClaim = rolesClaim;
        }

        public String getPermissionsClaim() {
            return permissionsClaim;
        }

        public void setPermissionsClaim(String permissionsClaim) {
            this.permissionsClaim = permissionsClaim;
        }

        public String getOrganizationClaim() {
            return organizationClaim;
        }

        public void setOrganizationClaim(String organizationClaim) {
            this.organizationClaim = organizationClaim;
        }

        public String getDepartmentClaim() {
            return departmentClaim;
        }

        public void setDepartmentClaim(String departmentClaim) {
            this.departmentClaim = departmentClaim;
        }

        public String getSpecialtyClaim() {
            return specialtyClaim;
        }

        public void setSpecialtyClaim(String specialtyClaim) {
            this.specialtyClaim = specialtyClaim;
        }

        public String getStateClaim() {
            return stateClaim;
        }

        public void setStateClaim(String stateClaim) {
            this.stateClaim = stateClaim;
        }

        public String getRegionClaim() {
            return regionClaim;
        }

        public void setRegionClaim(String regionClaim) {
            this.regionClaim = regionClaim;
        }

        public String getAuthorityPrefix() {
            return authorityPrefix;
        }

        public void setAuthorityPrefix(String authorityPrefix) {
            this.authorityPrefix = authorityPrefix;
        }
    }

    /** Audit configuration. */
    public static class Audit {
        private boolean enabled = true;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }
    }

    /** Optional permission cache. */
    public static class Cache {
        private boolean enabled = false;
        private long ttlSeconds = 300;
        private long maximumSize = 10_000;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public long getTtlSeconds() {
            return ttlSeconds;
        }

        public void setTtlSeconds(long ttlSeconds) {
            this.ttlSeconds = ttlSeconds;
        }

        public long getMaximumSize() {
            return maximumSize;
        }

        public void setMaximumSize(long maximumSize) {
            this.maximumSize = maximumSize;
        }
    }

    /** Web/security auto-configuration behaviour. */
    public static class Web {
        /** Whether to auto-configure the JWT resource-server SecurityFilterChain. */
        private boolean configureSecurity = true;
        /** Paths that bypass authentication (health checks, dev token endpoint, docs). */
        private List<String> publicPaths = new ArrayList<>(List.of("/actuator/health/**"));
        /** Body message for 403 responses. */
        private String accessDeniedMessage = "Access Denied";
        /** Body message for 401 responses. */
        private String unauthorizedMessage = "Unauthorized";

        public boolean isConfigureSecurity() {
            return configureSecurity;
        }

        public void setConfigureSecurity(boolean configureSecurity) {
            this.configureSecurity = configureSecurity;
        }

        public List<String> getPublicPaths() {
            return publicPaths;
        }

        public void setPublicPaths(List<String> publicPaths) {
            this.publicPaths = publicPaths;
        }

        public String getAccessDeniedMessage() {
            return accessDeniedMessage;
        }

        public void setAccessDeniedMessage(String accessDeniedMessage) {
            this.accessDeniedMessage = accessDeniedMessage;
        }

        public String getUnauthorizedMessage() {
            return unauthorizedMessage;
        }

        public void setUnauthorizedMessage(String unauthorizedMessage) {
            this.unauthorizedMessage = unauthorizedMessage;
        }
    }
}

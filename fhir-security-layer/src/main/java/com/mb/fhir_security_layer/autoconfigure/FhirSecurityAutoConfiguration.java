package com.mb.fhir_security_layer.autoconfigure;

import com.mb.fhir_security_layer.audit.NoOpAuditLogger;
import com.mb.fhir_security_layer.audit.Slf4jAuditLogger;
import com.mb.fhir_security_layer.cache.CacheNames;
import com.mb.fhir_security_layer.engine.DefaultPolicyDecisionPoint;
import com.mb.fhir_security_layer.engine.PolicyDecisionPoint;
import com.mb.fhir_security_layer.engine.abac.AbacEngine;
import com.mb.fhir_security_layer.engine.abac.AbacRule;
import com.mb.fhir_security_layer.engine.abac.AssignedClinicianRule;
import com.mb.fhir_security_layer.engine.abac.SameOrganizationRule;
import com.mb.fhir_security_layer.engine.abac.SpelAbacRule;
import com.mb.fhir_security_layer.engine.rbac.DefaultPermissionMapper;
import com.mb.fhir_security_layer.engine.rbac.PermissionRegistry;
import com.mb.fhir_security_layer.engine.rbac.RbacEngine;
import com.mb.fhir_security_layer.security.DefaultTenantResolver;
import com.mb.fhir_security_layer.security.JwtClaimMappings;
import com.mb.fhir_security_layer.security.JwtSubjectResolver;
import com.mb.fhir_security_layer.security.NoOpFhirResourceResolver;
import com.mb.fhir_security_layer.service.AuthorizationService;
import com.mb.fhir_security_layer.service.DefaultAuthorizationService;
import com.mb.fhir_security_layer.spi.AccessRule;
import com.mb.fhir_security_layer.spi.AuditLogger;
import com.mb.fhir_security_layer.spi.FhirResourceResolver;
import com.mb.fhir_security_layer.spi.PermissionMapper;
import com.mb.fhir_security_layer.spi.SubjectResolver;
import com.mb.fhir_security_layer.spi.TenantResolver;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.context.annotation.Bean;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Primary auto-configuration: registers the transport-agnostic authorization core — RBAC/ABAC
 * engines, the Policy Decision Point, the {@link AuthorizationService}, the JWT subject resolver, the
 * tenant resolver, the resource resolver, and the audit logger.
 *
 * <p>Every bean is {@code @ConditionalOnMissingBean}, so any of them can be replaced by simply
 * declaring your own. Activated unless {@code fhir-security.enabled=false}.
 */
@AutoConfiguration
@EnableConfigurationProperties(FhirSecurityProperties.class)
@ConditionalOnProperty(prefix = "fhir-security", name = "enabled", havingValue = "true", matchIfMissing = true)
public class FhirSecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public PermissionMapper fhirPermissionMapper() {
        return new DefaultPermissionMapper();
    }

    @Bean
    @ConditionalOnMissingBean
    public PermissionRegistry fhirPermissionRegistry(FhirSecurityProperties properties,
                                                     ObjectProvider<CacheManager> cacheManagers) {
        Map<String, Set<String>> globalRoles = toRolePermissionMap(properties.getRoles());

        Map<String, Map<String, Set<String>>> tenantRoles = new LinkedHashMap<>();
        properties.getOrganizations().forEach((tenant, org) -> {
            if (org.getRoles() != null && !org.getRoles().isEmpty()) {
                tenantRoles.put(tenant, toRolePermissionMap(org.getRoles()));
            }
        });

        Cache cache = null;
        if (properties.getCache().isEnabled()) {
            CacheManager cacheManager = cacheManagers.getIfAvailable();
            if (cacheManager != null) {
                cache = cacheManager.getCache(CacheNames.PERMISSIONS);
            }
        }
        return new PermissionRegistry(globalRoles, tenantRoles, cache);
    }

    @Bean
    @ConditionalOnMissingBean
    public RbacEngine fhirRbacEngine(PermissionRegistry permissionRegistry, PermissionMapper permissionMapper) {
        return new RbacEngine(permissionRegistry, permissionMapper);
    }

    @Bean
    @ConditionalOnMissingBean
    public AbacEngine fhirAbacEngine(FhirSecurityProperties properties, ObjectProvider<AbacRule> ruleBeans) {
        List<AbacRule> rules = new ArrayList<>();
        FhirSecurityProperties.Abac abac = properties.getAbac();
        if (abac.isSameOrganization()) {
            rules.add(new SameOrganizationRule());
        }
        if (abac.isAssignedClinician()) {
            rules.add(new AssignedClinicianRule());
        }
        for (FhirSecurityProperties.RuleConfig rule : abac.getRules()) {
            rules.add(new SpelAbacRule(
                    rule.getName(),
                    rule.getWhen(),
                    rule.getEffect(),
                    new LinkedHashSet<>(rule.getAppliesToResources()),
                    new LinkedHashSet<>(rule.getAppliesToRoles()),
                    rule.getOrder()));
        }
        // Application-contributed AbacRule beans (in addition to the built-ins above).
        ruleBeans.orderedStream().forEach(rules::add);
        return new AbacEngine(rules);
    }

    @Bean
    @ConditionalOnMissingBean
    public SubjectResolver fhirSubjectResolver(FhirSecurityProperties properties) {
        return new JwtSubjectResolver(toClaimMappings(properties.getJwt()));
    }

    @Bean
    @ConditionalOnMissingBean
    public TenantResolver fhirTenantResolver() {
        return new DefaultTenantResolver();
    }

    @Bean
    @ConditionalOnMissingBean
    public FhirResourceResolver fhirResourceResolver() {
        return new NoOpFhirResourceResolver();
    }

    @Bean
    @ConditionalOnMissingBean
    public AuditLogger fhirAuditLogger(FhirSecurityProperties properties) {
        return properties.getAudit().isEnabled() ? new Slf4jAuditLogger() : new NoOpAuditLogger();
    }

    @Bean
    @ConditionalOnMissingBean
    public PolicyDecisionPoint fhirPolicyDecisionPoint(RbacEngine rbacEngine,
                                                       AbacEngine abacEngine,
                                                       ObjectProvider<AccessRule> customRules,
                                                       AuditLogger auditLogger,
                                                       FhirSecurityProperties properties) {
        List<AccessRule> rules = customRules.orderedStream().toList();
        return new DefaultPolicyDecisionPoint(
                rbacEngine, abacEngine, rules, auditLogger,
                properties.isSuperAdminOverride(), properties.getCombiningAlgorithm());
    }

    @Bean
    @ConditionalOnMissingBean
    public AuthorizationService fhirAuthorizationService(PolicyDecisionPoint policyDecisionPoint,
                                                         FhirSecurityProperties properties) {
        return new DefaultAuthorizationService(policyDecisionPoint, properties.getWeb().getAccessDeniedMessage());
    }

    // ---- helpers ----

    private static Map<String, Set<String>> toRolePermissionMap(Map<String, FhirSecurityProperties.RoleConfig> roles) {
        Map<String, Set<String>> map = new LinkedHashMap<>();
        if (roles != null) {
            roles.forEach((role, config) ->
                    map.put(role, new LinkedHashSet<>(config == null ? Set.of() : config.getPermissions())));
        }
        return map;
    }

    private static JwtClaimMappings toClaimMappings(FhirSecurityProperties.Jwt jwt) {
        return new JwtClaimMappings(
                jwt.getUserIdClaim(),
                jwt.getRolesClaim(),
                jwt.getPermissionsClaim(),
                jwt.getOrganizationClaim(),
                jwt.getDepartmentClaim(),
                jwt.getSpecialtyClaim(),
                jwt.getStateClaim(),
                jwt.getRegionClaim(),
                jwt.getAuthorityPrefix());
    }
}

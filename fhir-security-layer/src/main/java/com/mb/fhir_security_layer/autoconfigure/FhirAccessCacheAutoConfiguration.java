package com.mb.fhir_security_layer.autoconfigure;

import com.mb.fhir_security_layer.cache.CacheNames;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.cache.CacheManager;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.context.annotation.Bean;

/**
 * Provides a minimal in-memory {@link CacheManager} for permission memoisation when
 * {@code fhir-security.cache.enabled=true} and the application has not supplied its own. To use
 * Caffeine or Redis instead, add the dependency and declare a {@code CacheManager} bean (e.g.
 * {@code CaffeineCacheManager} / {@code RedisCacheManager}) — this fallback then backs off via
 * {@code @ConditionalOnMissingBean}.
 *
 * <p>Ordered {@code before} {@link FhirSecurityAutoConfiguration} so the {@code PermissionRegistry}
 * can pick up the cache when it is created.
 */
@AutoConfiguration(before = FhirSecurityAutoConfiguration.class)
@ConditionalOnProperty(prefix = "fhir-security.cache", name = "enabled", havingValue = "true")
public class FhirAccessCacheAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(CacheManager.class)
    public CacheManager fhirSecurityCacheManager() {
        return new ConcurrentMapCacheManager(CacheNames.PERMISSIONS, CacheNames.DECISIONS);
    }
}

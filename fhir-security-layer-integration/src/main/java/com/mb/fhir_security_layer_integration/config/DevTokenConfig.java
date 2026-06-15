package com.mb.fhir_security_layer_integration.config;

import com.github.benmanes.caffeine.cache.Caffeine;
import com.mb.fhir_security_layer.cache.CacheNames;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.CacheManager;
import org.springframework.cache.caffeine.CaffeineCacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Two demo-time beans:
 * <ul>
 *   <li>a {@link JwtEncoder} that signs dev tokens with the same HS256 secret the starter uses to
 *       <em>validate</em> them — so {@code /auth/token} can mint working bearer tokens locally;</li>
 *   <li>a Caffeine-backed {@link CacheManager} that the starter's {@code PermissionRegistry} uses for
 *       the permission cache (demonstrating pluggable caching — swap for {@code RedisCacheManager} to
 *       use Redis). Backs the framework's default in-memory fallback off via {@code @ConditionalOnMissingBean}.</li>
 * </ul>
 *
 * <p>In production, tokens are issued by your IdP and validated via
 * {@code spring.security.oauth2.resourceserver.jwt.*}; neither of these beans is needed.
 */
@Configuration
public class DevTokenConfig {

    @Bean
    public JwtEncoder jwtEncoder(@Value("${fhir-security.jwt.secret}") String secret) {
        SecretKey key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        JWKSource<SecurityContext> jwkSource = new ImmutableSecret<>(key);
        return new NimbusJwtEncoder(jwkSource);
    }

    @Bean
    public CacheManager cacheManager() {
        CaffeineCacheManager cacheManager = new CaffeineCacheManager(CacheNames.PERMISSIONS, CacheNames.DECISIONS);
        cacheManager.setCaffeine(Caffeine.newBuilder()
                .maximumSize(10_000)
                .expireAfterWrite(Duration.ofMinutes(5)));
        return cacheManager;
    }
}

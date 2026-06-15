package com.mb.fhir_security_layer.autoconfigure;

import com.mb.fhir_security_layer.security.FhirJwtAuthenticationConverter;
import com.mb.fhir_security_layer.security.JwtClaimMappings;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Auto-configures a stateless JWT resource-server {@link SecurityFilterChain} so that adding the
 * starter secures the application with no hand-written security code.
 *
 * <p>Ordered {@code before} Spring Boot's default servlet security auto-configuration, so this chain
 * wins over the default form-login/basic chain. It still backs off entirely if the application
 * declares its own {@code SecurityFilterChain} (via {@code @ConditionalOnMissingBean}) or sets
 * {@code fhir-security.web.configure-security=false}.
 *
 * <p>For local development a symmetric HS256 {@code JwtDecoder} is created when
 * {@code fhir-security.jwt.secret} is set; production deployments instead configure
 * {@code spring.security.oauth2.resourceserver.jwt.*} (JWKS/issuer), whose decoder is used as-is.
 */
@AutoConfiguration(
        beforeName = "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(SecurityFilterChain.class)
@ConditionalOnProperty(prefix = "fhir-security", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(FhirSecurityProperties.class)
public class FhirSecurityWebAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public FhirJwtAuthenticationConverter fhirJwtAuthenticationConverter(FhirSecurityProperties properties) {
        FhirSecurityProperties.Jwt jwt = properties.getJwt();
        JwtClaimMappings mappings = new JwtClaimMappings(
                jwt.getUserIdClaim(), jwt.getRolesClaim(), jwt.getPermissionsClaim(),
                jwt.getOrganizationClaim(), jwt.getDepartmentClaim(), jwt.getSpecialtyClaim(),
                jwt.getStateClaim(), jwt.getRegionClaim(), jwt.getAuthorityPrefix());
        return new FhirJwtAuthenticationConverter(mappings);
    }

    /**
     * Development-friendly symmetric decoder. Only created when a shared secret is configured and no
     * other {@link JwtDecoder} (e.g. a JWKS-backed one from Spring Boot) is present.
     */
    @Bean
    @ConditionalOnMissingBean(JwtDecoder.class)
    @ConditionalOnProperty(prefix = "fhir-security.jwt", name = "secret")
    public JwtDecoder fhirJwtDecoder(FhirSecurityProperties properties) {
        byte[] secretBytes = properties.getJwt().getSecret().getBytes(StandardCharsets.UTF_8);
        SecretKey key = new SecretKeySpec(secretBytes, "HmacSHA256");
        return NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "fhir-security.web", name = "configure-security",
            havingValue = "true", matchIfMissing = true)
    public SecurityFilterChain fhirSecurityFilterChain(HttpSecurity http,
                                                       FhirJwtAuthenticationConverter converter,
                                                       FhirSecurityProperties properties) throws Exception {
        List<String> publicPaths = properties.getWeb().getPublicPaths();
        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> {
                    if (publicPaths != null && !publicPaths.isEmpty()) {
                        auth.requestMatchers(publicPaths.toArray(new String[0])).permitAll();
                    }
                    auth.anyRequest().authenticated();
                })
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.jwtAuthenticationConverter(converter)))
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(authenticationEntryPoint(properties))
                        .accessDeniedHandler(accessDeniedHandler(properties)));
        return http.build();
    }

    @Bean
    @ConditionalOnMissingBean
    public FhirAccessDeniedAdvice fhirAccessDeniedAdvice(FhirSecurityProperties properties) {
        return new FhirAccessDeniedAdvice(properties);
    }

    /** 401 for missing/invalid credentials. */
    private AuthenticationEntryPoint authenticationEntryPoint(FhirSecurityProperties properties) {
        String message = properties.getWeb().getUnauthorizedMessage();
        return (request, response, authException) ->
                writeJson(response, HttpStatus.UNAUTHORIZED.value(), message);
    }

    /** 403 for authenticated-but-forbidden requests handled in the filter chain. */
    private AccessDeniedHandler accessDeniedHandler(FhirSecurityProperties properties) {
        String message = properties.getWeb().getAccessDeniedMessage();
        return (request, response, accessDeniedException) ->
                writeJson(response, HttpStatus.FORBIDDEN.value(), message);
    }

    private static void writeJson(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"status\":" + status + ",\"message\":\"" + escape(message) + "\"}");
    }

    private static String escape(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}

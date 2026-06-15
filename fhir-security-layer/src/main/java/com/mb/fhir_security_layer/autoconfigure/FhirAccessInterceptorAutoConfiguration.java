package com.mb.fhir_security_layer.autoconfigure;

import com.mb.fhir_security_layer.interceptor.FhirAccessAspect;
import com.mb.fhir_security_layer.interceptor.HapiFhirAuthorizationInterceptor;
import com.mb.fhir_security_layer.service.AuthorizationService;
import com.mb.fhir_security_layer.spi.FhirResourceResolver;
import com.mb.fhir_security_layer.spi.SubjectResolver;
import com.mb.fhir_security_layer.spi.TenantResolver;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Registers the enforcement points: the {@link FhirAccessAspect} (always, for {@code @FhirAccess}
 * method security) and the {@link HapiFhirAuthorizationInterceptor} (only when HAPI FHIR is on the
 * classpath). The HAPI bean lives in a nested {@code @ConditionalOnClass}-gated configuration so that
 * applications without HAPI never load HAPI types.
 */
@AutoConfiguration(after = FhirSecurityAutoConfiguration.class)
@ConditionalOnProperty(prefix = "fhir-security", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(FhirSecurityProperties.class)
public class FhirAccessInterceptorAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public FhirAccessAspect fhirAccessAspect(AuthorizationService authorizationService,
                                             SubjectResolver subjectResolver,
                                             TenantResolver tenantResolver,
                                             FhirResourceResolver resourceResolver,
                                             FhirSecurityProperties properties) {
        return new FhirAccessAspect(authorizationService, subjectResolver, tenantResolver,
                resourceResolver, properties.getEnvironment());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "ca.uhn.fhir.interceptor.api.Hook")
    static class HapiInterceptorConfiguration {

        @Bean
        @ConditionalOnMissingBean
        public HapiFhirAuthorizationInterceptor hapiFhirAuthorizationInterceptor(
                AuthorizationService authorizationService,
                SubjectResolver subjectResolver,
                TenantResolver tenantResolver,
                FhirResourceResolver resourceResolver,
                FhirSecurityProperties properties) {
            return new HapiFhirAuthorizationInterceptor(authorizationService, subjectResolver,
                    tenantResolver, resourceResolver, properties.getEnvironment(),
                    properties.getWeb().getAccessDeniedMessage());
        }
    }
}

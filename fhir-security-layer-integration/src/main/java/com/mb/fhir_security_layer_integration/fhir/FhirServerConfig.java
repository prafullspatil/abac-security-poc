package com.mb.fhir_security_layer_integration.fhir;

import ca.uhn.fhir.context.FhirContext;
import ca.uhn.fhir.rest.client.api.IGenericClient;
import ca.uhn.fhir.rest.server.RestfulServer;
import com.mb.fhir_security_layer.interceptor.HapiFhirAuthorizationInterceptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Stands up an embedded HAPI FHIR R4 {@code RestfulServer} at {@code /fhir/*} and attaches the
 * starter's {@link HapiFhirAuthorizationInterceptor} so every FHIR request (Patient read/search/...)
 * is authorized by the same RBAC/ABAC policy as the REST controllers — with no security code in the
 * resource providers.
 *
 * <p>Also exposes an {@link IGenericClient} pointed at a configurable base URL ({@code sample.fhir.base-url}),
 * representing the "outbound to Epic/Cerner/HAPI" leg of the architecture.
 */
@Configuration
public class FhirServerConfig {

    @Bean
    public FhirContext fhirContext() {
        return FhirContext.forR4();
    }

    @Bean
    public ServletRegistrationBean<RestfulServer> fhirServletRegistration(
            FhirContext fhirContext,
            InMemoryPatientResourceProvider patientProvider,
            ObjectProvider<HapiFhirAuthorizationInterceptor> authorizationInterceptor) {

        RestfulServer server = new RestfulServer(fhirContext);
        server.setResourceProviders(patientProvider);
        // The interceptor bean is contributed by the starter (HAPI on classpath); attach it if present.
        authorizationInterceptor.ifAvailable(server::registerInterceptor);

        ServletRegistrationBean<RestfulServer> registration = new ServletRegistrationBean<>(server, "/fhir/*");
        registration.setName("FhirServlet");
        registration.setLoadOnStartup(1);
        return registration;
    }

    @Bean
    public IGenericClient fhirClient(FhirContext fhirContext,
                                     @Value("${sample.fhir.base-url:http://localhost:8080/fhir}") String baseUrl) {
        return fhirContext.newRestfulGenericClient(baseUrl);
    }
}

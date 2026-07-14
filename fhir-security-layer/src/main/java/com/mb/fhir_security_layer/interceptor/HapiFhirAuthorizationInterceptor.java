package com.mb.fhir_security_layer.interceptor;

import ca.uhn.fhir.interceptor.api.Hook;
import ca.uhn.fhir.interceptor.api.Interceptor;
import ca.uhn.fhir.interceptor.api.Pointcut;
import ca.uhn.fhir.rest.api.RestOperationTypeEnum;
import ca.uhn.fhir.rest.api.server.RequestDetails;
import ca.uhn.fhir.rest.server.exceptions.ForbiddenOperationException;
import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.EnvironmentContext;
import com.mb.fhir_security_layer.model.FhirAction;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.RequestContext;
import com.mb.fhir_security_layer.model.Subject;
import com.mb.fhir_security_layer.service.AuthorizationService;
import com.mb.fhir_security_layer.spi.FhirResourceResolver;
import com.mb.fhir_security_layer.spi.SubjectResolver;
import com.mb.fhir_security_layer.spi.TenantResolver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Server-side Policy Enforcement Point for an embedded HAPI FHIR {@code RestfulServer}. Registered as
 * a HAPI {@code @Interceptor}, it hooks every incoming request before it reaches a resource provider,
 * maps the HAPI {@link RestOperationTypeEnum} to a {@link FhirAction}, builds an
 * {@link AuthorizationContext} from the JWT-authenticated subject and the targeted resource, and
 * denies with a FHIR {@code 403 OperationOutcome} when the {@link AuthorizationService} says so.
 *
 * <p>This lets the same RBAC/ABAC policy that guards {@code @FhirAccess} service methods also guard
 * direct FHIR traffic (Patient read/search/update/delete, Observation, Practitioner, Encounter, ...)
 * with no per-provider security code. Non-resource operations (e.g. {@code metadata}/CapabilityStatement)
 * are intentionally not enforced.
 *
 * <p>The class is only instantiated when HAPI is on the classpath (guarded by {@code @ConditionalOnClass}
 * in the auto-configuration), so applications that do not embed a HAPI server never load it.
 */
@Interceptor
public class HapiFhirAuthorizationInterceptor {

    private static final Logger log = LoggerFactory.getLogger(HapiFhirAuthorizationInterceptor.class);

    private final AuthorizationService authorizationService;
    private final SubjectResolver subjectResolver;
    private final TenantResolver tenantResolver;
    private final FhirResourceResolver resourceResolver;
    private final String environment;
    private final String accessDeniedMessage;

    public HapiFhirAuthorizationInterceptor(AuthorizationService authorizationService,
                                            SubjectResolver subjectResolver,
                                            TenantResolver tenantResolver,
                                            FhirResourceResolver resourceResolver,
                                            String environment,
                                            String accessDeniedMessage) {
        this.authorizationService = authorizationService;
        this.subjectResolver = subjectResolver;
        this.tenantResolver = tenantResolver;
        this.resourceResolver = resourceResolver;
        this.environment = environment;
        this.accessDeniedMessage = (accessDeniedMessage == null || accessDeniedMessage.isBlank())
                ? "Access Denied" : accessDeniedMessage;
    }

    @Hook(Pointcut.SERVER_INCOMING_REQUEST_PRE_HANDLED)
    public void authorizeIncomingRequest(RequestDetails requestDetails, RestOperationTypeEnum operationType) {
        FhirAction action = mapAction(operationType);
        if (action == null) {
            return; // metadata / capability / system operations are not access-controlled here
        }

        String resourceType = requestDetails.getResourceName();
        String resourceId = (requestDetails.getId() != null) ? requestDetails.getId().getIdPart() : null;

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        Subject subject = subjectResolver.resolve(authentication).orElse(null);
        String tenant = (subject == null) ? null : tenantResolver.resolveTenant(subject, authentication);

        RequestContext.Builder requestBuilder = RequestContext.builder()
                .httpMethod(requestDetails.getRequestType() == null ? null : requestDetails.getRequestType().name())
                .endpoint(requestDetails.getCompleteUrl())
                .action(action)
                .resourceType(resourceType);

        // For READ and SEARCH actions, also accept LIMITED permission variants (e.g., PATIENT_READ_LIMITED)
        // This aligns with how @FhirAccess controllers can specify multiple acceptable permissions.
        if (resourceType != null && (action == FhirAction.READ || action == FhirAction.SEARCH)) {
            String basePermission = resourceType.toUpperCase() + "_READ";
            requestBuilder.requiredPermissions(java.util.Set.of(basePermission, basePermission + "_LIMITED"));
        }

        RequestContext request = requestBuilder.build();

        AuthorizationContext context = AuthorizationContext.builder()
                .subject(subject)
                .resource(FhirResource.of(resourceType, resourceId))
                .request(request)
                .environment(EnvironmentContext.now(environment))
                .tenantId(tenant)
                .build();

        if (resourceId != null && resourceType != null && resourceResolver.supports(resourceType)) {
            context = resourceResolver.resolve(resourceType, resourceId, context)
                    .map(context::withResource)
                    .orElse(context);
        }

        Decision decision = authorizationService.authorize(context);
        if (!decision.isPermitted()) {
            log.debug("HAPI request denied: {} {} -> {}", action, resourceType, decision.reason());
            throw new ForbiddenOperationException(accessDeniedMessage);
        }
    }

    /** Map a HAPI operation to a logical action; {@code null} means "not access-controlled here". */
    private FhirAction mapAction(RestOperationTypeEnum operationType) {
        if (operationType == null) {
            return null;
        }
        return switch (operationType.name()) {
            case "READ" -> FhirAction.READ;
            case "VREAD" -> FhirAction.VREAD;
            case "SEARCH_TYPE", "SEARCH_SYSTEM" -> FhirAction.SEARCH;
            case "CREATE" -> FhirAction.CREATE;
            case "UPDATE" -> FhirAction.UPDATE;
            case "PATCH" -> FhirAction.PATCH;
            case "DELETE" -> FhirAction.DELETE;
            case "HISTORY_INSTANCE", "HISTORY_TYPE", "HISTORY_SYSTEM" -> FhirAction.HISTORY;
            default -> null;
        };
    }
}

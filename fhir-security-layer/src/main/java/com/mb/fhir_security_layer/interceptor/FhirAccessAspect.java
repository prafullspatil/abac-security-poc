package com.mb.fhir_security_layer.interceptor;

import com.mb.fhir_security_layer.annotation.FhirAccess;
import com.mb.fhir_security_layer.annotation.FhirResourceId;
import com.mb.fhir_security_layer.annotation.FhirResourceType;
import com.mb.fhir_security_layer.context.AuthorizationDecisionHolder;
import com.mb.fhir_security_layer.context.TenantContextHolder;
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
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.reflect.MethodSignature;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Policy Enforcement Point for the {@link FhirAccess} annotation. Wraps every invocation of an
 * annotated method (or any method of an annotated type), assembles an {@link AuthorizationContext}
 * from the current authentication, the annotation metadata, and any {@link FhirResourceId} /
 * {@link FhirResourceType} arguments, resolves resource attributes for ABAC, then delegates the
 * decision to the {@link AuthorizationService}.
 *
 * <p>A denial raises {@code FhirAccessDeniedException} (a Spring {@code AccessDeniedException}); a
 * permit binds the {@link Decision} to the thread (so obligations such as {@code LIMITED_VIEW} are
 * visible to the method) and proceeds.
 */
@Aspect
public class FhirAccessAspect {

    private final AuthorizationService authorizationService;
    private final SubjectResolver subjectResolver;
    private final TenantResolver tenantResolver;
    private final FhirResourceResolver resourceResolver;
    private final String environment;

    public FhirAccessAspect(AuthorizationService authorizationService,
                            SubjectResolver subjectResolver,
                            TenantResolver tenantResolver,
                            FhirResourceResolver resourceResolver,
                            String environment) {
        this.authorizationService = authorizationService;
        this.subjectResolver = subjectResolver;
        this.tenantResolver = tenantResolver;
        this.resourceResolver = resourceResolver;
        this.environment = environment;
    }

    @Around("@annotation(com.mb.fhir_security_layer.annotation.FhirAccess) "
            + "|| @within(com.mb.fhir_security_layer.annotation.FhirAccess)")
    public Object enforce(ProceedingJoinPoint joinPoint) throws Throwable {
        MethodSignature signature = (MethodSignature) joinPoint.getSignature();
        Method method = signature.getMethod();
        FhirAccess access = resolveAnnotation(method);
        if (access == null) {
            // Defensive: pointcut matched but no annotation found (should not happen).
            return joinPoint.proceed();
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        Subject subject = subjectResolver.resolve(authentication).orElse(null);
        String tenant = (subject == null) ? null : tenantResolver.resolveTenant(subject, authentication);

        ResourceRef ref = extractResourceRef(method, joinPoint.getArgs(), access);
        RequestContext request = buildRequest(access, ref, method);

        AuthorizationContext context = AuthorizationContext.builder()
                .subject(subject)
                .resource(FhirResource.of(ref.type, ref.id))
                .request(request)
                .environment(EnvironmentContext.now(environment))
                .tenantId(tenant)
                .build();

        context = resolveResourceAttributes(context, ref);

        // checkAccess throws FhirAccessDeniedException on denial (rendered as 403 by the advice).
        Decision decision = authorizationService.checkAccess(context);

        AuthorizationDecisionHolder.set(decision);
        TenantContextHolder.set(tenant);
        try {
            return joinPoint.proceed();
        } finally {
            AuthorizationDecisionHolder.clear();
            TenantContextHolder.clear();
        }
    }

    private FhirAccess resolveAnnotation(Method method) {
        FhirAccess onMethod = AnnotatedElementUtils.findMergedAnnotation(method, FhirAccess.class);
        if (onMethod != null) {
            return onMethod;
        }
        return AnnotatedElementUtils.findMergedAnnotation(method.getDeclaringClass(), FhirAccess.class);
    }

    private RequestContext buildRequest(FhirAccess access, ResourceRef ref, Method method) {
        RequestContext.Builder builder = RequestContext.builder()
                .resourceType(ref.type)
                .action(FhirAction.fromString(access.action()))
                .requireAllPermissions(access.requireAllPermissions())
                .requiredRoles(merge(access.role(), access.roles()))
                .requiredPermissions(merge(access.permission(), access.permissions()));

        ServletRequestAttributes attrs = currentRequest();
        if (attrs != null) {
            builder.httpMethod(attrs.getRequest().getMethod());
            builder.endpoint(attrs.getRequest().getRequestURI());
        } else {
            builder.endpoint(method.getDeclaringClass().getSimpleName() + "." + method.getName());
        }
        return builder.build();
    }

    /** Reads @FhirResourceId / @FhirResourceType arguments; supports bare ids and {@code Type/id} refs. */
    private ResourceRef extractResourceRef(Method method, Object[] args, FhirAccess access) {
        ResourceRef ref = new ResourceRef();
        ref.type = blankToNull(access.resource());

        Parameter[] params = method.getParameters();
        for (int i = 0; i < params.length && i < args.length; i++) {
            if (hasAnnotation(params[i], FhirResourceType.class) && args[i] != null) {
                ref.type = String.valueOf(args[i]);
            }
            if (hasAnnotation(params[i], FhirResourceId.class) && args[i] != null) {
                String raw = String.valueOf(args[i]);
                int slash = raw.indexOf('/');
                if (slash > 0) {
                    ref.type = raw.substring(0, slash);
                    ref.id = raw.substring(slash + 1);
                } else {
                    ref.id = blankToNull(raw);
                }
            }
        }
        return ref;
    }

    private AuthorizationContext resolveResourceAttributes(AuthorizationContext context, ResourceRef ref) {
        if (ref.id == null || ref.type == null || !resourceResolver.supports(ref.type)) {
            return context;
        }
        return resourceResolver.resolve(ref.type, ref.id, context)
                .map(context::withResource)
                .orElse(context);
    }

    private static Set<String> merge(String single, String[] many) {
        Set<String> out = new LinkedHashSet<>();
        if (single != null && !single.isBlank()) {
            out.add(single.trim());
        }
        if (many != null) {
            Arrays.stream(many).filter(s -> s != null && !s.isBlank()).map(String::trim).forEach(out::add);
        }
        return out;
    }

    private static boolean hasAnnotation(Parameter parameter, Class<? extends Annotation> type) {
        return parameter.isAnnotationPresent(type);
    }

    private static ServletRequestAttributes currentRequest() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes sra) {
            return sra;
        }
        return null;
    }

    private static String blankToNull(String s) {
        return (s == null || s.isBlank()) ? null : s;
    }

    /** Mutable holder used while assembling the resource reference from annotation + arguments. */
    private static final class ResourceRef {
        private String type;
        private String id;
    }
}

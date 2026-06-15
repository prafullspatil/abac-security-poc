package com.mb.fhir_security_layer_integration.rule;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.StandardRoles;
import com.mb.fhir_security_layer.spi.AccessRule;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.ZoneId;

/**
 * Example custom {@link AccessRule} demonstrating the extension point: a DELEGATE may only act during
 * business hours. Being a {@code @Component}, it is auto-discovered and consulted by the PDP for
 * every decision — no registration needed.
 *
 * <p>The window is configurable via {@code sample.delegate.start-hour} / {@code end-hour} and defaults
 * to 0–24 (always allowed) so the demo and tests are deterministic regardless of wall-clock time. Set,
 * e.g., {@code start-hour: 8, end-hour: 18} to actually restrict delegate access to 08:00–18:00.
 */
@Component
public class DelegateBusinessHoursRule implements AccessRule {

    private final int startHour;
    private final int endHour;

    public DelegateBusinessHoursRule(@Value("${sample.delegate.start-hour:0}") int startHour,
                                     @Value("${sample.delegate.end-hour:24}") int endHour) {
        this.startHour = startHour;
        this.endHour = endHour;
    }

    @Override
    public boolean supports(AuthorizationContext context) {
        return context.getSubject() != null && context.getSubject().hasRole(StandardRoles.DELEGATE);
    }

    @Override
    public boolean evaluate(AuthorizationContext context) {
        int hour = context.getEnvironment().getAccessTime().atZone(ZoneId.systemDefault()).getHour();
        return hour >= startHour && hour < endHour;
    }

    @Override
    public String getName() {
        return "DelegateBusinessHoursRule";
    }
}

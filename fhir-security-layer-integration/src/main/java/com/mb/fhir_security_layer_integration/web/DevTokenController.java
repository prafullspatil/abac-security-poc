package com.mb.fhir_security_layer_integration.web;

import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * DEVELOPMENT-ONLY helper that mints signed HS256 JWTs so the demo can be driven with curl, without an
 * external identity provider. This endpoint is on the {@code public-paths} allow-list. Never expose
 * anything like it in production — tokens must come from your IdP / SMART-on-FHIR authorization server.
 *
 * <pre>{@code
 * curl -s -X POST "http://localhost:8080/auth/token?userId=123&role=CLINICIAN&organization=hospital-a"
 * }</pre>
 */
@RestController
@RequestMapping("/auth")
public class DevTokenController {

    private static final long TTL_SECONDS = 3600;

    private final JwtEncoder jwtEncoder;

    public DevTokenController(JwtEncoder jwtEncoder) {
        this.jwtEncoder = jwtEncoder;
    }

    @PostMapping("/token")
    public Map<String, Object> mintToken(@RequestParam String userId,
                                         @RequestParam String role,
                                         @RequestParam(required = false) String organization,
                                         @RequestParam(required = false) String department,
                                         @RequestParam(required = false) String state) {
        Instant now = Instant.now();
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .subject(userId)
                .issuer("fhir-security-sample")
                .issuedAt(now)
                .expiresAt(now.plus(TTL_SECONDS, ChronoUnit.SECONDS))
                .claim("roles", List.of(role));
        if (organization != null) {
            claims.claim("organization", organization);
        }
        if (department != null) {
            claims.claim("department", department);
        }
        if (state != null) {
            claims.claim("state", state);
        }

        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        String token = jwtEncoder.encode(JwtEncoderParameters.from(header, claims.build())).getTokenValue();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("access_token", token);
        response.put("token_type", "Bearer");
        response.put("expires_in", TTL_SECONDS);
        response.put("authorization_header", "Bearer " + token);
        return response;
    }
}

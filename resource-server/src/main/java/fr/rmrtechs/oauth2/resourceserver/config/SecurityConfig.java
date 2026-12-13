package fr.rmrtechs.oauth2.resourceserver.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.web.SecurityFilterChain;

import java.time.Instant;
import java.util.Objects;

/**
 * Every endpoint requires a valid bearer token (ADR-04): no scope, authentication only. A missing
 * or invalid token is answered with {@code 401} and a {@code WWW-Authenticate: Bearer} header
 * (RFC 6750).
 * <p>
 * Tokens are validated locally (ADR-03) by the decoder Spring Boot builds from the
 * {@code spring.security.oauth2.resourceserver.jwt.*} properties (ADR-13): JWKS signature
 * check with RS256 enforced, then expiry, issuer, audience and subject.
 * <p>
 * Spring Security 7 also serves an anonymous RFC 9728 metadata document at
 * {@code /.well-known/oauth-protected-resource}, outside the authorization rules below. It cannot
 * be turned off without fighting the framework and exposes nothing sensitive (ADR-13).
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()))
                // stateless API, credentials in a header rather than a cookie: no CSRF exposure
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable);
        return http.build();
    }

    /**
     * Requires the {@code exp} claim. Spring Security only checks expiry when the claim is present,
     * so a token without {@code exp} would otherwise be valid forever (ADR-07). Spring Boot adds
     * every {@code OAuth2TokenValidator<Jwt>} bean to the validators it configures from properties.
     */
    @Bean
    OAuth2TokenValidator<Jwt> expiryRequiredValidator() {
        return new JwtClaimValidator<Instant>(JwtClaimNames.EXP, Objects::nonNull);
    }

    /**
     * Requires a non-blank {@code sub} claim. Spring Security does not validate the subject at all,
     * so a correctly signed token without one would be accepted with no identity behind it, and
     * the endpoint would greet {@code null} (ADR-07). Blank is rejected too, as the authorization
     * server never issues a blank subject (ADR-05). {@link JwtClaimValidator} already fails on a
     * missing claim, so the predicate only has to deal with the value.
     */
    @Bean
    OAuth2TokenValidator<Jwt> subjectRequiredValidator() {
        return new JwtClaimValidator<String>(JwtClaimNames.SUB, subject -> !subject.isBlank());
    }
}

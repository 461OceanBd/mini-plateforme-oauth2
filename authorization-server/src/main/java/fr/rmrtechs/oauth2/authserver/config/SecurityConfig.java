package fr.rmrtechs.oauth2.authserver.config;

import fr.rmrtechs.oauth2.authserver.key.JwksController;
import fr.rmrtechs.oauth2.authserver.key.KeyRotationController;
import fr.rmrtechs.oauth2.authserver.token.TokenController;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * The authorization server endpoints are public by design (ADR-02): this configuration states it
 * explicitly and denies everything else.
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, JwksController.BASE_PATH + JwksController.JWKS_PATH).permitAll()
                        .requestMatchers(HttpMethod.POST, TokenController.BASE_PATH + TokenController.TOKEN_PATH).permitAll()
                        // demo-only, unprotected by design (ADR-09, "Known limitations")
                        .requestMatchers(HttpMethod.POST, KeyRotationController.BASE_PATH + KeyRotationController.ROTATE_PATH).permitAll()
                        // let Spring Boot render error responses instead of masking them
                        .requestMatchers("/error").permitAll()
                        .anyRequest().denyAll())
                // stateless API without cookies: no session, hence no CSRF exposure
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable);
        return http.build();
    }
}

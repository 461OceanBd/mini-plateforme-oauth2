package fr.rmrtechs.oauth2.authserver.config;

import fr.rmrtechs.oauth2.authserver.key.SigningKeyManager;
import fr.rmrtechs.oauth2.authserver.token.TokenProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.time.Clock;

/**
 * Wiring for token issuance (ADR-12): the Nimbus-backed encoder gets its keys from the
 * {@link SigningKeyManager}, which stays the only holder of private keys.
 */
@Configuration
@EnableConfigurationProperties(TokenProperties.class)
public class TokenConfig {

    @Bean
    JwtEncoder jwtEncoder(SigningKeyManager signingKeyManager) {
        return new NimbusJwtEncoder(signingKeyManager);
    }

    /** System clock in production; tests build the issuer with a fixed clock. */
    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }
}

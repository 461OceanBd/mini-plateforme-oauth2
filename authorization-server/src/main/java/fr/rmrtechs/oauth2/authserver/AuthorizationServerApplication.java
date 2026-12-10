package fr.rmrtechs.oauth2.authserver;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;

/**
 * The default in-memory user (with a generated password) is excluded: this server has no user
 * accounts, token issuance is anonymous by design (ADR-02).
 */
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class AuthorizationServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthorizationServerApplication.class, args);
    }
}

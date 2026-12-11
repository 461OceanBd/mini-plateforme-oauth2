package fr.rmrtechs.oauth2.resourceserver.config;

import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import static fr.rmrtechs.oauth2.resourceserver.config.FakeAuthorizationServer.JWKS_PATH;
import static fr.rmrtechs.oauth2.resourceserver.config.FakeAuthorizationServer.generateKey;
import static fr.rmrtechs.oauth2.resourceserver.config.FakeAuthorizationServer.sign;
import static fr.rmrtechs.oauth2.resourceserver.config.FakeAuthorizationServer.validClaims;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The RS side of the ADR-09 scenario, through the real decoder and an HTTP JWKS: the JWKS is
 * cached, and reloaded when a token carries an unknown {@code kid} (ADR-08).
 * <p>
 * Its own context and fake server, so that the JWKS cache state is not shared with other tests.
 */
@SpringBootTest
@AutoConfigureMockMvc
class KeyRotationTest {

    private static final FakeAuthorizationServer AUTHORIZATION_SERVER = new FakeAuthorizationServer();

    @Autowired
    private MockMvcTester mvc;

    @DynamicPropertySource
    static void authorizationServer(DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.jwk-set-uri", AUTHORIZATION_SERVER::jwksUri);
        registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", () -> FakeAuthorizationServer.ISSUER);
    }

    @AfterAll
    static void stopAuthorizationServer() {
        AUTHORIZATION_SERVER.close();
    }

    @Test
    void acceptsTokensSignedBeforeAndAfterARotation() {
        RSAKey firstKey = generateKey();
        AUTHORIZATION_SERVER.publish(firstKey);
        String tokenA = sign(firstKey, validClaims("alice").build());

        assertThat(callHello(tokenA)).hasStatusOk();
        assertThat(callHello(tokenA)).hasStatusOk();
        // the JWKS is fetched once, then served from the cache
        assertThat(AUTHORIZATION_SERVER.requestedPaths()).containsExactly(JWKS_PATH);

        // rotation on the AS: a new key is published and signs new tokens
        RSAKey secondKey = generateKey();
        AUTHORIZATION_SERVER.publish(secondKey);
        String tokenB = sign(secondKey, validClaims("bob").build());

        MvcTestResult resultB = callHello(tokenB);
        assertThat(resultB).hasStatusOk();
        assertThat(resultB).bodyJson().extractingPath("$.message").isEqualTo("Hello, bob");
        // the unknown kid triggered exactly one reload, without restarting or reconfiguring the RS
        assertThat(AUTHORIZATION_SERVER.requestedPaths()).containsExactly(JWKS_PATH, JWKS_PATH);

        // the old key is still published, so tokens it signed remain valid
        assertThat(callHello(tokenA)).hasStatusOk();
        // only the JWKS was ever requested: no OpenID discovery despite issuer-uri
        assertThat(AUTHORIZATION_SERVER.requestedPaths()).containsOnly(JWKS_PATH);
    }

    private MvcTestResult callHello(String token) {
        return mvc.get().uri("/api/hello").header(HttpHeaders.AUTHORIZATION, "Bearer " + token).exchange();
    }
}

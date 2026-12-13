package fr.rmrtechs.oauth2.resourceserver.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import java.time.Instant;
import java.util.Date;
import java.util.stream.Stream;

import static fr.rmrtechs.oauth2.resourceserver.config.FakeAuthorizationServer.generateKey;
import static fr.rmrtechs.oauth2.resourceserver.config.FakeAuthorizationServer.sign;
import static fr.rmrtechs.oauth2.resourceserver.config.FakeAuthorizationServer.validClaims;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Named.named;

/**
 * Level 2 of ADR-15: real, signed JWTs go through the real decoder configured by
 * {@code application.properties}, with the JWKS served over HTTP. This tests <em>our</em>
 * validation rules (ADR-06, ADR-07), which {@code jwt()} would bypass.
 * <p>
 * Tokens are built relative to the current time with margins far larger than a test run, so
 * there is no sleep and no flakiness.
 */
@SpringBootTest
@AutoConfigureMockMvc
class JwtValidationTest {

    private static final String HELLO_URI = "/api/hello";

    private static final FakeAuthorizationServer AUTHORIZATION_SERVER = new FakeAuthorizationServer();
    private static final RSAKey PUBLISHED_KEY = generateKey();

    static {
        AUTHORIZATION_SERVER.publish(PUBLISHED_KEY);
    }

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
    void acceptsAValidToken() {
        MvcTestResult result = callHello(sign(PUBLISHED_KEY, validClaims("alice").build()));

        assertThat(result).hasStatusOk();
        assertThat(result).bodyJson().extractingPath("$.message").isEqualTo("Hello, alice");
    }

    @Test
    void toleratesASmallClockSkew() {
        // Expired 30 s ago: within Spring Security's default 60 s tolerance (ADR-07)
        String token = sign(PUBLISHED_KEY, validClaims("alice")
                .issueTime(secondsFromNow(-330))
                .expirationTime(secondsFromNow(-30))
                .build());

        assertThat(callHello(token)).hasStatusOk();
    }

    @ParameterizedTest
    @MethodSource("invalidTokens")
    void rejectsAnInvalidTokenWithABearerError(String token) {
        MvcTestResult result = callHello(token);

        assertThat(result).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(result).headers().containsHeader(HttpHeaders.WWW_AUTHENTICATE);
        assertThat(result.getResponse().getHeader(HttpHeaders.WWW_AUTHENTICATE))
                .startsWith("Bearer").contains("error=\"invalid_token\"");
    }

    static Stream<Named<String>> invalidTokens() {
        return Stream.of(
                named("tampered payload", tamperedToken()),
                named("signed by an unpublished key", sign(generateKey(), validClaims("alice").build())),
                named("wrong issuer", sign(PUBLISHED_KEY, validClaims("alice").issuer("http://evil.test").build())),
                named("wrong audience", sign(PUBLISHED_KEY, validClaims("alice").audience("other-api").build())),
                named("no audience", sign(PUBLISHED_KEY, validClaims("alice").audience((String) null).build())),
                named("no subject", sign(PUBLISHED_KEY, validClaims(null).build())),
                named("blank subject", sign(PUBLISHED_KEY, validClaims(" ").build())),
                named("expired beyond the clock skew", sign(PUBLISHED_KEY, validClaims("alice")
                        .issueTime(secondsFromNow(-420))
                        .expirationTime(secondsFromNow(-120))
                        .build())),
                named("no expiry", sign(PUBLISHED_KEY, validClaims("alice").expirationTime(null).build())),
                named("unsigned (alg: none)", new PlainJWT(validClaims("alice").build()).serialize()),
                named("HS256 with the public key as secret (algorithm confusion)", algorithmConfusionToken()),
                named("not a JWT", "not-a-jwt"));
    }

    /** Valid signature for the original payload, then the subject is changed to "admin". */
    private static String tamperedToken() {
        try {
            SignedJWT original = SignedJWT.parse(sign(PUBLISHED_KEY, validClaims("alice").build()));
            Base64URL forgedPayload = Base64URL.encode(validClaims("admin").build().toString());
            return new SignedJWT(original.getHeader().toBase64URL(), forgedPayload, original.getSignature()).serialize();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The classic attack against verifiers that trust the {@code alg} header: an HMAC signature
     * computed with the RSA public key, which anyone can download from the JWKS.
     */
    private static String algorithmConfusionToken() {
        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(PUBLISHED_KEY.getKeyID()).build(),
                    validClaims("alice").build());
            jwt.sign(new MACSigner(PUBLISHED_KEY.toRSAPublicKey().getEncoded()));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Date secondsFromNow(long seconds) {
        return Date.from(Instant.now().plusSeconds(seconds));
    }

    private MvcTestResult callHello(String token) {
        return mvc.get().uri(HELLO_URI).header(HttpHeaders.AUTHORIZATION, "Bearer " + token).exchange();
    }
}

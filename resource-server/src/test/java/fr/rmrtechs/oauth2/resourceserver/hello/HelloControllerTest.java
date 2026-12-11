package fr.rmrtechs.oauth2.resourceserver.hello;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;

/**
 * Level 1 of ADR-15: access rules only. {@code jwt()} injects an already authenticated token and
 * bypasses decoding, so signature and claim validation are covered by {@code JwtValidationTest}.
 */
@SpringBootTest
@AutoConfigureMockMvc
class HelloControllerTest {

    private static final String HELLO_URI = "/api/hello";

    @Autowired
    private MockMvcTester mvc;

    @Test
    void greetsTheTokenSubject() {
        MvcTestResult result = mvc.get().uri(HELLO_URI)
                .with(jwt().jwt(token -> token.subject("alice")))
                .exchange();

        assertThat(result).hasStatusOk().hasContentTypeCompatibleWith(MediaType.APPLICATION_JSON);
        assertThat(result).bodyJson().extractingPath("$.message").isEqualTo("Hello, alice");
    }

    @Test
    void rejectsARequestWithoutTokenWithABearerChallenge() {
        MvcTestResult result = mvc.get().uri(HELLO_URI).exchange();

        assertThat(result).hasStatus(HttpStatus.UNAUTHORIZED);
        // RFC 6750 §3: no error code when the request carries no credentials
        assertThat(result.getResponse().getHeader(HttpHeaders.WWW_AUTHENTICATE))
                .startsWith("Bearer").doesNotContain("error=");
    }
    @Test
    void requiresATokenOnEveryEndpoint() {
        assertThat(mvc.get().uri("/anything-else")).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    /**
     * The one anonymous endpoint, added by Spring Security 7 itself (RFC 9728) and kept on purpose
     * (ADR-13): this test makes it explicit and checks it only describes the resource.
     */
    @Test
    void servesTheProtectedResourceMetadataAnonymously() {
        MvcTestResult result = mvc.get().uri("/.well-known/oauth-protected-resource").exchange();

        assertThat(result).hasStatusOk().hasContentTypeCompatibleWith(MediaType.APPLICATION_JSON);
        assertThat(result).bodyJson().extractingPath("$.bearer_methods_supported").asArray().containsExactly("header");
        assertThat(result).bodyJson().doesNotHavePath("$.jwks_uri");
    }
}

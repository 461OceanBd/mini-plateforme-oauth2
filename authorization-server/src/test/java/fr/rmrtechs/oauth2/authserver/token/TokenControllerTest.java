package fr.rmrtechs.oauth2.authserver.token;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;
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

/**
 * Full application context: exercises the HTTP contract of ADR-05 with the real security
 * configuration and the configured token settings.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TokenControllerTest {

    private static final String TOKEN_URI = "/oauth2/token";

    @Autowired
    private MockMvcTester mvc;

    @Test
    void issuesATokenForTheSubjectAnonymously() throws Exception {
        MvcTestResult result = mvc.post().uri(TOKEN_URI)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .formField("subject", "alice")
                .exchange();

        assertThat(result).hasStatusOk().hasContentTypeCompatibleWith(MediaType.APPLICATION_JSON);
        assertThat(result).bodyJson().extractingPath("$.token_type").isEqualTo("Bearer");
        assertThat(result).bodyJson().extractingPath("$.expires_in").isEqualTo(300);
        assertThatResponseIsNotCacheable(result);

        String accessToken = JsonPath.read(result.getResponse().getContentAsString(), "$.access_token");
        SignedJWT token = SignedJWT.parse(accessToken);
        assertThat(token.getJWTClaimsSet().getSubject()).isEqualTo("alice");
        assertThat(token.getJWTClaimsSet().getIssuer()).isEqualTo("http://localhost:9000");
        assertThat(token.getJWTClaimsSet().getAudience()).containsExactly("hello-api");
    }

    @Test
    void rejectsAMissingSubject() {
        MvcTestResult result = mvc.post().uri(TOKEN_URI)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .exchange();

        assertThatIsInvalidRequest(result);
    }

    @Test
    void rejectsABlankSubject() {
        MvcTestResult result = mvc.post().uri(TOKEN_URI)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .formField("subject", "   ")
                .exchange();

        assertThatIsInvalidRequest(result);
    }

    @Test
    void rejectsARepeatedSubject() {
        MvcTestResult result = mvc.post().uri(TOKEN_URI)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .formField("subject", "alice", "bob")
                .exchange();

        assertThatIsInvalidRequest(result);
    }

    @Test
    void rejectsASubjectSentInTheUrl() {
        MvcTestResult result = mvc.post().uri(TOKEN_URI + "?subject=alice")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .exchange();

        assertThatIsInvalidRequest(result);
    }

    @Test
    void rejectsAnythingButAFormBody() {
        MvcTestResult result = mvc.post().uri(TOKEN_URI)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"subject\":\"alice\"}")
                .exchange();

        assertThat(result).hasStatus(HttpStatus.UNSUPPORTED_MEDIA_TYPE);
    }

    @Test
    void deniesOtherMethodsOnTheTokenEndpoint() {
        assertThat(mvc.get().uri(TOKEN_URI)).hasStatus(HttpStatus.FORBIDDEN);
    }

    private static void assertThatIsInvalidRequest(MvcTestResult result) {
        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST).hasContentTypeCompatibleWith(MediaType.APPLICATION_JSON);
        assertThat(result).bodyJson().extractingPath("$.error").isEqualTo("invalid_request");
        assertThat(result).bodyJson().extractingPath("$.error_description").asString().isNotBlank();
        assertThat(result).bodyJson().doesNotHavePath("$.access_token");
        assertThatResponseIsNotCacheable(result);
    }

    private static void assertThatResponseIsNotCacheable(MvcTestResult result) {
        assertThat(result).headers().hasValue(HttpHeaders.CACHE_CONTROL, "no-store");
        assertThat(result).headers().hasValue(HttpHeaders.PRAGMA, "no-cache");
    }
}

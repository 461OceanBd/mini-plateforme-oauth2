package fr.rmrtechs.oauth2.authserver.key;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Full application context: rotation through the real security configuration, and the AS side of
 * the ADR-09 scenario, checked over HTTP only, as a resource server would see it.
 * <p>
 * Rotation changes the key state of the shared context, hence {@link DirtiesContext}: other test
 * classes get a fresh context with a single key.
 */
@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext
class KeyRotationControllerTest {

    private static final String ROTATE_URI = "/oauth2/keys/rotate";

    @Autowired
    private MockMvcTester mvc;

    @Autowired
    private SigningKeyManager signingKeyManager;

    @Test
    void rotatesAnonymouslyAndReturnsTheNewKeyId() {
        String previousKeyId = signingKeyManager.activeKeyId();

        MvcTestResult result = mvc.post().uri(ROTATE_URI).exchange();

        assertThat(result).hasStatusOk().hasContentTypeCompatibleWith(MediaType.APPLICATION_JSON);
        assertThat(result).bodyJson().extractingPath("$.kid")
                .isEqualTo(signingKeyManager.activeKeyId())
                .isNotEqualTo(previousKeyId);
    }

    @Test
    void tokensSignedBeforeAndAfterARotationAreBothVerifiableWithThePublishedJwks() throws Exception {
        SignedJWT tokenA = issueToken("alice");
        String newKeyId = JsonPath.read(mvc.post().uri(ROTATE_URI).exchange().getResponse().getContentAsString(), "$.kid");
        SignedJWT tokenB = issueToken("bob");

        assertThat(tokenB.getHeader().getKeyID()).isEqualTo(newKeyId).isNotEqualTo(tokenA.getHeader().getKeyID());

        JWKSet jwks = JWKSet.parse(mvc.get().uri("/oauth2/jwks").exchange().getResponse().getContentAsString());
        assertThat(isVerifiable(tokenA, jwks)).isTrue();
        assertThat(isVerifiable(tokenB, jwks)).isTrue();
    }

    @Test
    void deniesOtherMethodsOnTheRotationEndpoint() {
        assertThat(mvc.get().uri(ROTATE_URI)).hasStatus(HttpStatus.FORBIDDEN);
    }

    private SignedJWT issueToken(String subject) throws Exception {
        MvcTestResult result = mvc.post().uri("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .formField("subject", subject)
                .exchange();
        return SignedJWT.parse(JsonPath.<String>read(result.getResponse().getContentAsString(), "$.access_token"));
    }

    private static boolean isVerifiable(SignedJWT token, JWKSet jwks) throws Exception {
        return token.verify(new RSASSAVerifier(jwks.getKeyByKeyId(token.getHeader().getKeyID()).toRSAKey()));
    }
}

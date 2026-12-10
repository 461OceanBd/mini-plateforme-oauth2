package fr.rmrtechs.oauth2.authserver.web;

import fr.rmrtechs.oauth2.authserver.key.SigningKeyManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Full application context: exercises the real security configuration along with the endpoint.
 */
@SpringBootTest
@AutoConfigureMockMvc
class JwksControllerTest {

    @Autowired
    private MockMvcTester mvc;

    @Autowired
    private SigningKeyManager signingKeyManager;

    @Test
    void publishesThePublicSigningKeyAnonymously() {
        MvcTestResult result = mvc.get().uri("/oauth2/jwks").exchange();

        assertThat(result).hasStatusOk().hasContentTypeCompatibleWith(MediaType.APPLICATION_JSON);
        assertThat(result).bodyJson().extractingPath("$.keys").asArray().hasSize(1);
        assertThat(result).bodyJson().extractingPath("$.keys[0].kid").isEqualTo(signingKeyManager.activeKeyId());
        assertThat(result).bodyJson().extractingPath("$.keys[0].kty").isEqualTo("RSA");
        assertThat(result).bodyJson().extractingPath("$.keys[0].alg").isEqualTo("RS256");
        assertThat(result).bodyJson().extractingPath("$.keys[0].use").isEqualTo("sig");
        assertThat(result).bodyJson().extractingPath("$.keys[0].n").isNotNull();
        assertThat(result).bodyJson().extractingPath("$.keys[0].e").isNotNull();
    }

    @Test
    void neverExposesPrivateKeyParameters() {
        MvcTestResult result = mvc.get().uri("/oauth2/jwks").exchange();

        // RSA private parameters defined by RFC 7518 §6.3.2
        assertThat(result).bodyJson().doesNotHavePath("$.keys[0].d");
        assertThat(result).bodyJson().doesNotHavePath("$.keys[0].p");
        assertThat(result).bodyJson().doesNotHavePath("$.keys[0].q");
        assertThat(result).bodyJson().doesNotHavePath("$.keys[0].dp");
        assertThat(result).bodyJson().doesNotHavePath("$.keys[0].dq");
        assertThat(result).bodyJson().doesNotHavePath("$.keys[0].qi");
    }

    @Test
    void deniesAnyEndpointThatIsNotExplicitlyPublic() {
        assertThat(mvc.get().uri("/anything-else")).hasStatus(HttpStatus.FORBIDDEN);
        assertThat(mvc.post().uri("/oauth2/jwks")).hasStatus(HttpStatus.FORBIDDEN);
    }
}

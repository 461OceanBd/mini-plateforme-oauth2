package fr.rmrtechs.oauth2.authserver.token;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import fr.rmrtechs.oauth2.authserver.key.SigningKeyManager;
import fr.rmrtechs.oauth2.authserver.token.exception.InvalidTokenRequestException;
import fr.rmrtechs.oauth2.authserver.token.model.IssuedToken;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tokens are parsed and verified with Nimbus directly, independently of the Spring encoder, as a
 * resource server would do.
 */
class TokenServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-15T10:00:00Z");
    private static final Duration TTL = Duration.ofMinutes(5);

    private final SigningKeyManager signingKeyManager = new SigningKeyManager();
    private final TokenService service = new TokenService(
            new NimbusJwtEncoder(signingKeyManager),
            signingKeyManager,
            new TokenProperties("http://issuer.test", "test-api", TTL),
            Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void issuesTheExpectedClaims() throws Exception {
        JWTClaimsSet claims = parse(service.issue("alice")).getJWTClaimsSet();

        assertThat(claims.getIssuer()).isEqualTo("http://issuer.test");
        assertThat(claims.getSubject()).isEqualTo("alice");
        assertThat(claims.getAudience()).containsExactly("test-api");
        assertThat(claims.getIssueTime()).isEqualTo(Date.from(NOW));
        assertThat(claims.getExpirationTime()).isEqualTo(Date.from(NOW.plus(TTL)));
        assertThat(claims.getJWTID()).isNotBlank();
    }

    @Test
    void reportsTheConfiguredLifetime() {
        assertThat(service.issue("alice").expiresIn()).isEqualTo(TTL);
    }

    @Test
    void keepsTheSubjectAsIs() throws Exception {
        assertThat(parse(service.issue(" alice ")).getJWTClaimsSet().getSubject()).isEqualTo(" alice ");
    }

    @Test
    void signsWithRs256AndTheActiveKeyId() throws Exception {
        SignedJWT token = parse(service.issue("alice"));

        assertThat(token.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(token.getHeader().getKeyID()).isEqualTo(signingKeyManager.activeKeyId());
    }

    @Test
    void producesASignatureVerifiableWithThePublishedKey() throws Exception {
        SignedJWT token = parse(service.issue("alice"));
        RSAKey publishedKey = signingKeyManager.publicJwkSet()
                .getKeyByKeyId(token.getHeader().getKeyID()).toRSAKey();

        assertThat(token.verify(new RSASSAVerifier(publishedKey))).isTrue();
    }

    @Test
    void signatureCoversThePayload() throws Exception {
        SignedJWT original = parse(service.issue("alice"));
        RSAKey publishedKey = signingKeyManager.publicJwkSet()
                .getKeyByKeyId(original.getHeader().getKeyID()).toRSAKey();

        // Forge a payload with another subject and keep the original header and signature
        JWTClaimsSet forgedClaims = new JWTClaimsSet.Builder(original.getJWTClaimsSet()).subject("admin").build();
        Base64URL forgedPayload = Base64URL.encode(forgedClaims.toString());
        SignedJWT forged = new SignedJWT(original.getHeader().toBase64URL(), forgedPayload, original.getSignature());

        assertThat(forged.getJWTClaimsSet().getSubject()).isEqualTo("admin");
        assertThat(forged.verify(new RSASSAVerifier(publishedKey))).isFalse();
    }

    @Test
    void signsWithTheNewKeyAfterARotation() throws Exception {
        String previousKeyId = parse(service.issue("alice")).getHeader().getKeyID();

        String newKeyId = signingKeyManager.rotate();
        SignedJWT token = parse(service.issue("alice"));

        // With two RS256 keys published, signing only works because the header names the kid
        assertThat(token.getHeader().getKeyID()).isEqualTo(newKeyId).isNotEqualTo(previousKeyId);
        RSAKey publishedKey = signingKeyManager.publicJwkSet().getKeyByKeyId(newKeyId).toRSAKey();
        assertThat(token.verify(new RSASSAVerifier(publishedKey))).isTrue();
    }

    @Test
    void givesEachTokenAUniqueId() throws Exception {
        String firstId = parse(service.issue("alice")).getJWTClaimsSet().getJWTID();
        String secondId = parse(service.issue("alice")).getJWTClaimsSet().getJWTID();

        assertThat(firstId).isNotEqualTo(secondId);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "   "})
    void rejectsAMissingOrBlankSubject(String subject) {
        assertThatExceptionOfType(InvalidTokenRequestException.class).isThrownBy(() -> service.issue(subject));
    }

    private static SignedJWT parse(IssuedToken token) throws Exception {
        return SignedJWT.parse(token.value());
    }
}

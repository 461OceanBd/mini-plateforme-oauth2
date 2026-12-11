package fr.rmrtechs.oauth2.authserver.key;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SigningKeyManagerTest {

    private final SigningKeyManager manager = new SigningKeyManager();

    @Test
    void publishesTheActiveKeyAsAnRs256SigningKey() {
        List<JWK> published = manager.publicJwkSet().getKeys();

        assertThat(published).singleElement().satisfies(key -> {
            assertThat(key.getKeyID()).isEqualTo(manager.activeKeyId());
            assertThat(key.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
            assertThat(key.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
            assertThat(key.toRSAKey().size()).isEqualTo(2048);
        });
    }

    @Test
    void neverPublishesPrivateKeyMaterial() {
        assertThat(manager.publicJwkSet().getKeys())
                .allSatisfy(key -> assertThat(key.isPrivate()).isFalse());
    }

    @Test
    void usesTheRfc7638ThumbprintAsKeyId() throws Exception {
        JWK published = manager.publicJwkSet().getKeyByKeyId(manager.activeKeyId());

        assertThat(published.computeThumbprint().toString()).isEqualTo(manager.activeKeyId());
    }

    @Test
    void providesThePrivateKeyToTheSignerWhenSelectedByKeyId() {
        JWKSelector selector = new JWKSelector(new JWKMatcher.Builder().keyID(manager.activeKeyId()).build());

        List<JWK> selected = manager.get(selector, null);

        assertThat(selected).singleElement().satisfies(key -> {
            assertThat(key).isInstanceOf(RSAKey.class);
            assertThat(key.isPrivate()).isTrue();
        });
    }

    @Test
    void generatesDistinctKeysForEachInstance() {
        assertThat(new SigningKeyManager().activeKeyId()).isNotEqualTo(manager.activeKeyId());
    }

    @Test
    void rotationActivatesANewKeyAndReturnsItsId() {
        String previousKeyId = manager.activeKeyId();

        String newKeyId = manager.rotate();

        assertThat(newKeyId).isNotEqualTo(previousKeyId).isEqualTo(manager.activeKeyId());
    }

    @Test
    void rotationKeepsPreviousKeysPublished() {
        String firstKeyId = manager.activeKeyId();
        String secondKeyId = manager.rotate();
        String thirdKeyId = manager.rotate();

        assertThat(manager.publicJwkSet().getKeys())
                .extracting(JWK::getKeyID)
                .containsExactlyInAnyOrder(firstKeyId, secondKeyId, thirdKeyId);
    }

    @Test
    void neverPublishesPrivateKeyMaterialAfterRotation() {
        manager.rotate();

        assertThat(manager.publicJwkSet().getKeys())
                .hasSize(2)
                .allSatisfy(key -> assertThat(key.isPrivate()).isFalse());
    }

    @Test
    void stillProvidesThePreviousPrivateKeyToTheSignerAfterRotation() {
        String previousKeyId = manager.activeKeyId();
        manager.rotate();
        JWKSelector selector = new JWKSelector(new JWKMatcher.Builder().keyID(previousKeyId).build());

        assertThat(manager.get(selector, null)).singleElement()
                .satisfies(key -> assertThat(key.getKeyID()).isEqualTo(previousKeyId));
    }
}

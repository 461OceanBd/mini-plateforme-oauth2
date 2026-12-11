package fr.rmrtechs.oauth2.authserver.key;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Owns the RSA key pairs used to sign tokens. This is the only component that holds private keys.
 * <p>
 * Keys are generated in memory at start-up and are lost on restart (see ADR-09). Every key ever
 * generated stays published, so that tokens signed with an older key remain verifiable.
 * <p>
 * As a {@link JWKSource}, it hands the matching private key to the JWT encoder at signing time;
 * callers never get direct access to private key material.
 */
@Component
public class SigningKeyManager implements JWKSource<SecurityContext> {

    private static final int KEY_SIZE_BITS = 2048;

    private final List<RSAKey> keys = new CopyOnWriteArrayList<>();
    private volatile RSAKey activeKey;

    public SigningKeyManager() {
        RSAKey initialKey = generateKey();
        keys.add(initialKey);
        activeKey = initialKey;
    }

    /** Identifier ({@code kid}) of the key currently used to sign new tokens. */
    public String activeKeyId() {
        return activeKey.getKeyID();
    }

    /**
     * Simulated key rotation (ADR-09): generates a new key pair, publishes it and signs with it from
     * now on. Previous keys stay published, so tokens they signed remain verifiable until expiry.
     * <p>
     * The key is published <em>before</em> it becomes active, so that no token is ever signed with
     * a key missing from the JWKS. Synchronized so that concurrent rotations do not interleave.
     * Unlike a production rotation, the new key is not pre-published: activating it immediately is
     * what makes resource servers meet an unknown {@code kid} and reload the JWKS.
     *
     * @return the identifier ({@code kid}) of the new active key; never private key material
     */
    public synchronized String rotate() {
        RSAKey newKey = generateKey();
        keys.add(newKey);
        activeKey = newKey;
        return newKey.getKeyID();
    }

    /** All published keys, stripped of their private parts: the content of the JWKS endpoint. */
    public JWKSet publicJwkSet() {
        return allKeys().toPublicJWKSet();
    }

    @Override
    public List<JWK> get(JWKSelector jwkSelector, SecurityContext context) {
        return jwkSelector.select(allKeys());
    }

    private JWKSet allKeys() {
        return new JWKSet(new ArrayList<JWK>(keys));
    }

    private static RSAKey generateKey() {
        try {
            return new RSAKeyGenerator(KEY_SIZE_BITS)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    // kid = RFC 7638 thumbprint: derived from the public key, hence unique and stable
                    .keyIDFromThumbprint(true)
                    .generate();
        } catch (JOSEException e) {
            throw new IllegalStateException("Unable to generate an RSA signing key", e);
        }
    }
}

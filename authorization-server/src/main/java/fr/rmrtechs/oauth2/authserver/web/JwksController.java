package fr.rmrtechs.oauth2.authserver.web;

import fr.rmrtechs.oauth2.authserver.key.SigningKeyManager;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Publishes the public signing keys as a JWK Set (RFC 7517). Resource servers use it to verify
 * token signatures, picking the key whose {@code kid} matches the token header.
 */
@RestController
@RequestMapping(JwksController.BASE_PATH)
@RequiredArgsConstructor
public class JwksController {

    public static final String BASE_PATH = "/oauth2";
    public static final String JWKS_PATH = "/jwks";

    private final SigningKeyManager signingKeyManager;

    @GetMapping(path = JWKS_PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> jwks() {
        return signingKeyManager.publicJwkSet().toJSONObject();
    }
}

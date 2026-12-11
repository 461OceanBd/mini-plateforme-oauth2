package fr.rmrtechs.oauth2.authserver.key;

import fr.rmrtechs.oauth2.authserver.key.dto.KeyRotationResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Demo-only endpoint that simulates a key rotation (ADR-09). Kept apart from {@link JwksController}:
 * the JWKS is a standard read-only endpoint, rotation is an administrative action.
 * <p>
 * Deliberately unprotected (see "Known limitations"): in production it would require
 * authentication, and rotation would be scheduled rather than triggered over HTTP.
 */
@RestController
@RequestMapping(KeyRotationController.BASE_PATH)
@RequiredArgsConstructor
public class KeyRotationController {

    public static final String BASE_PATH = "/oauth2";
    public static final String ROTATE_PATH = "/keys/rotate";

    private final SigningKeyManager signingKeyManager;

    @PostMapping(path = ROTATE_PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    public KeyRotationResponse rotate() {
        return new KeyRotationResponse(signingKeyManager.rotate());
    }
}

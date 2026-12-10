package fr.rmrtechs.oauth2.authserver.token;

import fr.rmrtechs.oauth2.authserver.token.dto.TokenRequest;
import fr.rmrtechs.oauth2.authserver.token.dto.TokenResponse;
import fr.rmrtechs.oauth2.authserver.token.model.IssuedToken;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Token endpoint (ADR-05): a simple request, {@code subject} as a form parameter, answered with a
 * standard RFC 6749 response. Issuance is anonymous by design (ADR-02).
 * <p>
 * The request is built by {@link TokenRequestResolver}; errors are rendered by
 * {@code exception.TokenExceptionHandler} (package-private, not linkable from here).
 */
@RestController
@RequestMapping(TokenController.BASE_PATH)
@RequiredArgsConstructor
public class TokenController {

    public static final String BASE_PATH = "/oauth2";
    public static final String TOKEN_PATH = "/token";

    private final TokenService tokenService;

    @PostMapping(path = TOKEN_PATH,
            consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<TokenResponse> issueToken(TokenRequest request) {
        IssuedToken token = tokenService.issue(request.subject());

        return NoStoreResponse.status(HttpStatus.OK)
                .body(TokenResponse.bearer(token.value(), token.expiresIn().toSeconds()));
    }
}

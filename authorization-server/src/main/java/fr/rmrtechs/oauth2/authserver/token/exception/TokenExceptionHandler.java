package fr.rmrtechs.oauth2.authserver.token.exception;

import fr.rmrtechs.oauth2.authserver.token.NoStoreResponse;
import fr.rmrtechs.oauth2.authserver.token.TokenController;
import fr.rmrtechs.oauth2.authserver.token.dto.TokenErrorResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Turns token request errors into RFC 6749 §5.2 responses.
 * <p>
 * Limited to the {@link TokenController}: this error format belongs to the OAuth 2.0 token
 * endpoint and must not leak to the other endpoints.
 */
@RestControllerAdvice(assignableTypes = TokenController.class)
class TokenExceptionHandler {

    @ExceptionHandler(InvalidTokenRequestException.class)
    ResponseEntity<TokenErrorResponse> invalidRequest(InvalidTokenRequestException exception) {
        return NoStoreResponse.status(HttpStatus.BAD_REQUEST)
                .body(TokenErrorResponse.invalidRequest(exception.getMessage()));
    }
}

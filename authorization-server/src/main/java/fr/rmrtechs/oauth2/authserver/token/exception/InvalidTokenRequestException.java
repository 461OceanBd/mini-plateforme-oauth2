package fr.rmrtechs.oauth2.authserver.token.exception;

/**
 * The token request cannot be honoured as sent. The web layer turns it into an RFC 6749 §5.2
 * {@code invalid_request} error; the message is safe to return to the client.
 */
public class InvalidTokenRequestException extends RuntimeException {

    public InvalidTokenRequestException(String message) {
        super(message);
    }
}

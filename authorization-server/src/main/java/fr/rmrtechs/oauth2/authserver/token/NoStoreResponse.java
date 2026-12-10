package fr.rmrtechs.oauth2.authserver.token;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * Response builder shared by the token endpoint and its error handler. RFC 6749 §5.1: responses
 * of the token endpoint must not be cached by clients or intermediaries.
 */
public final class NoStoreResponse {

    private NoStoreResponse() {
    }

    public static ResponseEntity.BodyBuilder status(HttpStatus status) {
        return ResponseEntity.status(status)
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.PRAGMA, "no-cache");
    }
}

package fr.rmrtechs.oauth2.authserver.token.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Error response of the token endpoint, RFC 6749 §5.2. */
public record TokenErrorResponse(
        @JsonProperty("error") String error,
        @JsonProperty("error_description") String errorDescription) {

    private static final String INVALID_REQUEST = "invalid_request";

    public static TokenErrorResponse invalidRequest(String description) {
        return new TokenErrorResponse(INVALID_REQUEST, description);
    }
}

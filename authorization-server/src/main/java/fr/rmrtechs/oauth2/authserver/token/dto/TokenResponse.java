package fr.rmrtechs.oauth2.authserver.token.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Successful token response, RFC 6749 §5.1. */
public record TokenResponse(
        @JsonProperty("access_token") String accessToken,
        @JsonProperty("token_type") String tokenType,
        @JsonProperty("expires_in") long expiresIn) {

    private static final String BEARER = "Bearer";

    public static TokenResponse bearer(String accessToken, long expiresIn) {
        return new TokenResponse(accessToken, BEARER, expiresIn);
    }
}

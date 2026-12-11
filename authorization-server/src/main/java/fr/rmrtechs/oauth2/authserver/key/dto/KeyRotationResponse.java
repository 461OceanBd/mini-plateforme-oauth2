package fr.rmrtechs.oauth2.authserver.key.dto;

/** Result of a key rotation: the identifier of the new signing key, which new tokens carry as {@code kid}. */
public record KeyRotationResponse(String kid) {
}

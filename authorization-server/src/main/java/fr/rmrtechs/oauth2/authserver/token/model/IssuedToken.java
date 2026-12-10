package fr.rmrtechs.oauth2.authserver.token.model;

import java.time.Duration;

/**
 * Result of a token issuance, independent of any HTTP representation.
 *
 * @param value     the signed JWT, in its compact serialization
 * @param expiresIn how long the token remains valid from now
 */
public record IssuedToken(String value, Duration expiresIn) {
}

package fr.rmrtechs.oauth2.authserver.token.dto;

/**
 * Token request (ADR-05), built by {@code TokenRequestResolver} from the form body only.
 *
 * @param subject the subject the token is issued for; may be {@code null} or blank, the service
 *                decides whether it is acceptable
 */
public record TokenRequest(String subject) {
}

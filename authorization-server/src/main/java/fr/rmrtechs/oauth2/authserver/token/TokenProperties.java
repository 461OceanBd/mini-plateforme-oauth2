package fr.rmrtechs.oauth2.authserver.token;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.Assert;

import java.time.Duration;

/**
 * Token settings, shared by contract with the resource server: it must be configured with the
 * same issuer and audience (ADR-07, ADR-11).
 * <p>
 * Values are checked at start-up: a missing or invalid setting prevents the server from starting
 * instead of silently issuing tokens the resource server would reject.
 *
 * @param issuer   value of the {@code iss} claim: a logical identifier, not a URL used to reach the server
 * @param audience value of the {@code aud} claim: the API the tokens are intended for
 * @param ttl      token lifetime, short on purpose since tokens cannot be revoked (ADR-05)
 */
@ConfigurationProperties(prefix = "authserver.token")
public record TokenProperties(String issuer, String audience, Duration ttl) {

    public TokenProperties {
        Assert.hasText(issuer, "authserver.token.issuer must be set");
        Assert.hasText(audience, "authserver.token.audience must be set");
        Assert.isTrue(ttl != null && ttl.isPositive(), "authserver.token.ttl must be a positive duration");
    }
}

package fr.rmrtechs.oauth2.authserver.token;

import fr.rmrtechs.oauth2.authserver.key.SigningKeyManager;
import fr.rmrtechs.oauth2.authserver.token.exception.InvalidTokenRequestException;
import fr.rmrtechs.oauth2.authserver.token.model.IssuedToken;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Issues signed access tokens (ADR-07): header {@code alg} + {@code kid}, claims {@code iss},
 * {@code sub}, {@code aud}, {@code iat}, {@code exp}, {@code jti}.
 * <p>
 * Knows nothing about HTTP: it validates the subject and returns an {@link IssuedToken}. Time comes
 * from an injected {@link Clock} so that issuance and expiry are testable without waiting.
 */
@Service
@RequiredArgsConstructor
public class TokenService {

    private final JwtEncoder jwtEncoder;
    private final SigningKeyManager signingKeyManager;
    private final TokenProperties properties;
    private final Clock clock;

    /**
     * Issues a signed token for the given subject, taken as is (no trimming).
     *
     * @throws InvalidTokenRequestException if the subject is missing or blank
     */
    public IssuedToken issue(String subject) {
        if (!StringUtils.hasText(subject)) {
            throw new InvalidTokenRequestException("A non-blank subject is required");
        }

        Instant issuedAt = clock.instant();

        // The kid is mandatory: once several keys are published (rotation, ADR-09), the encoder
        // selects the signing key by kid and fails if the header does not identify exactly one.
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(signingKeyManager.activeKeyId())
                .build();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .subject(subject)
                .audience(List.of(properties.audience()))
                .issuedAt(issuedAt)
                .expiresAt(issuedAt.plus(properties.ttl()))
                .id(UUID.randomUUID().toString())
                .build();

        Jwt jwt = jwtEncoder.encode(JwtEncoderParameters.from(header, claims));
        return new IssuedToken(jwt.getTokenValue(), properties.ttl());
    }
}

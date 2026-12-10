package fr.rmrtechs.oauth2.authserver.token;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNoException;

class TokenPropertiesTest {

    private static final Duration FIVE_MINUTES = Duration.ofMinutes(5);

    @Test
    void acceptsACompleteConfiguration() {
        assertThatNoException().isThrownBy(() -> new TokenProperties("issuer", "audience", FIVE_MINUTES));
    }

    @Test
    void requiresAnIssuer() {
        assertThatIllegalArgumentException().isThrownBy(() -> new TokenProperties(" ", "audience", FIVE_MINUTES))
                .withMessageContaining("issuer");
    }

    @Test
    void requiresAnAudience() {
        assertThatIllegalArgumentException().isThrownBy(() -> new TokenProperties("issuer", null, FIVE_MINUTES))
                .withMessageContaining("audience");
    }

    @Test
    void requiresAPositiveLifetime() {
        assertThatIllegalArgumentException().isThrownBy(() -> new TokenProperties("issuer", "audience", null));
        assertThatIllegalArgumentException().isThrownBy(() -> new TokenProperties("issuer", "audience", Duration.ZERO));
        assertThatIllegalArgumentException().isThrownBy(() -> new TokenProperties("issuer", "audience", Duration.ofSeconds(-1)));
    }
}

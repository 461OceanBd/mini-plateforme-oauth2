package fr.rmrtechs.oauth2.authserver.config;

import fr.rmrtechs.oauth2.authserver.token.TokenRequestResolver;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

/**
 * Registers the resolver that builds the token request DTO. Custom resolvers are consulted before
 * Spring's catch-all data binding, so a {@code TokenRequest} parameter is never bound generically.
 */
@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
        resolvers.add(new TokenRequestResolver());
    }
}

package fr.rmrtechs.oauth2.authserver.token;

import fr.rmrtechs.oauth2.authserver.token.dto.TokenRequest;
import fr.rmrtechs.oauth2.authserver.token.exception.InvalidTokenRequestException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.core.MethodParameter;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Builds the {@link TokenRequest} of the token endpoint from the form body only.
 * <p>
 * Standard data binding cannot be used here: it reads the servlet parameter map, which merges the
 * query string with the form body and joins repeated values ({@code "alice,bob"}). Once bound, the
 * DTO cannot tell where its value came from. This resolver therefore rejects:
 * <ul>
 *     <li>a subject in the URL, which would end up in access logs (ADR-05);</li>
 *     <li>a repeated subject, forbidden by RFC 6749 §3.2.</li>
 * </ul>
 * Whether the subject itself is acceptable is decided by the service layer.
 */
public class TokenRequestResolver implements HandlerMethodArgumentResolver {

    static final String SUBJECT_PARAMETER = "subject";

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return TokenRequest.class.equals(parameter.getParameterType());
    }

    @Override
    public TokenRequest resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer,
                                        NativeWebRequest webRequest, WebDataBinderFactory binderFactory) {
        HttpServletRequest request = webRequest.getNativeRequest(HttpServletRequest.class);
        if (request == null) {
            throw new IllegalStateException("The token endpoint only supports servlet requests");
        }

        if (isInQueryString(request, SUBJECT_PARAMETER)) {
            throw new InvalidTokenRequestException("The subject must be sent in the request body, not in the URL");
        }
        String[] values = request.getParameterValues(SUBJECT_PARAMETER);
        if (values != null && values.length > 1) {
            throw new InvalidTokenRequestException("The subject parameter must not be repeated");
        }
        return new TokenRequest(values == null ? null : values[0]);
    }

    private static boolean isInQueryString(HttpServletRequest request, String parameter) {
        String query = request.getQueryString();
        return query != null
                && UriComponentsBuilder.newInstance().query(query).build().getQueryParams().containsKey(parameter);
    }
}

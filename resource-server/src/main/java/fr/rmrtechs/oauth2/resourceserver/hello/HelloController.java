package fr.rmrtechs.oauth2.resourceserver.hello;

import fr.rmrtechs.oauth2.resourceserver.hello.dto.HelloResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The protected Hello World. It performs no validation itself: by the time it runs, the security
 * filter chain has already verified the token, and it only reads the subject (ADR-04).
 * <p>
 * No service layer: there is no business logic beyond formatting a greeting (ADR-01).
 */
@RestController
@RequestMapping(HelloController.BASE_PATH)
public class HelloController {

    public static final String BASE_PATH = "/api";
    public static final String HELLO_PATH = "/hello";

    @GetMapping(path = HELLO_PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    public HelloResponse hello(@AuthenticationPrincipal Jwt jwt) {
        return new HelloResponse("Hello, " + jwt.getSubject());
    }
}

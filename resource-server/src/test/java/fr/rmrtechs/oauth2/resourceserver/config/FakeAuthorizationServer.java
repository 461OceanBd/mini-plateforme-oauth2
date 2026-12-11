package fr.rmrtechs.oauth2.resourceserver.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import okhttp3.Headers;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Stands in for the authorization server in level 2 tests (ADR-15): it signs real JWTs and serves
 * the matching JWK Set over HTTP from a {@link MockWebServer}. The tests depend on the HTTP
 * contract only (JWKS + JWT format), never on the authorization server code (ADR-10).
 */
final class FakeAuthorizationServer implements AutoCloseable {

    static final String JWKS_PATH = "/oauth2/jwks";
    static final String ISSUER = "http://issuer.test";
    static final String AUDIENCE = "hello-api";

    private final MockWebServer server = new MockWebServer();
    private final List<RSAKey> publishedKeys = new CopyOnWriteArrayList<>();
    private final List<String> requestedPaths = new CopyOnWriteArrayList<>();

    FakeAuthorizationServer() {
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                String path = request.getUrl().encodedPath();
                requestedPaths.add(path);
                if (!JWKS_PATH.equals(path)) {
                    return new MockResponse.Builder().code(404).build();
                }
                String body = new JWKSet(new ArrayList<JWK>(publishedKeys)).toPublicJWKSet().toString();
                return new MockResponse(200, Headers.of("Content-Type", "application/json"), body);
            }
        });
        try {
            server.start();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    String jwksUri() {
        return server.url(JWKS_PATH).toString();
    }

    /** Generates a key pair, as the AS does, without publishing it. */
    static RSAKey generateKey() {
        try {
            return new RSAKeyGenerator(2048)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .keyIDFromThumbprint(true)
                    .generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    void publish(RSAKey key) {
        publishedKeys.add(key);
    }

    /** Paths requested so far: proves the JWKS was (re)loaded, and nothing else was called. */
    List<String> requestedPaths() {
        return List.copyOf(requestedPaths);
    }

    /** Claims of a token the resource server must accept: valid for five more minutes. */
    static JWTClaimsSet.Builder validClaims(String subject) {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(subject)
                .audience(AUDIENCE)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(300)))
                .jwtID(UUID.randomUUID().toString());
    }

    static String sign(RSAKey key, JWTClaimsSet claims) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        server.close();
    }
}

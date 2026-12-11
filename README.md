# Mini OAuth 2.0 platform

Two Spring Boot REST APIs exploring the basics of OAuth 2.0 and JWT:

- **Authorization Server** (`authorization-server/`, port 9000) – issues RS256-signed JWTs for a
  given subject and publishes its public keys as a JWK Set. A demo endpoint simulates key rotation.
- **Resource Server** (`resource-server/`, port 8080) – exposes a secured *Hello World* endpoint
  and validates the tokens locally, including tokens signed with a newly rotated key.

Design decisions and rejected alternatives are documented in [docs/conception.md](docs/conception.md)
(ADR-01 to ADR-16).

## Architecture

```mermaid
sequenceDiagram
    participant C as Client (Postman, curl)
    participant AS as Authorization Server :9000
    participant RS as Resource Server :8080

    C->>AS: POST /oauth2/token (subject=alice)
    AS-->>C: access_token A (signed with key 1, kid 1)
    C->>RS: GET /api/hello (Bearer A)
    RS->>AS: GET /oauth2/jwks (first request only, then cached)
    RS-->>C: 200 {"message": "Hello, alice"}

    C->>AS: POST /oauth2/keys/rotate
    AS-->>C: {"kid": kid 2} (key 2 published and active, key 1 still published)
    C->>AS: POST /oauth2/token (subject=bob)
    AS-->>C: access_token B (signed with key 2)
    C->>RS: GET /api/hello (Bearer B)
    RS->>AS: GET /oauth2/jwks (unknown kid 2: reload)
    RS-->>C: 200 {"message": "Hello, bob"}
    C->>RS: GET /api/hello (Bearer A)
    RS-->>C: 200 {"message": "Hello, alice"} (key 1 still known)
```

The resource server never calls the authorization server per request: it verifies the signature
and the claims (`iss`, `aud`, `exp`) itself, with the public keys of the JWK Set (ADR-03). The two
services share no code: their only contract is HTTP, the JWK Set and the JWT format (ADR-10).

## Endpoints

| Service | Endpoint | Access | Purpose |
|---|---|---|---|
| AS | `POST /oauth2/token` | public | Issues a token. Form-urlencoded body with a single `subject` parameter. Answers in RFC 6749 §5.1 format, or `400 invalid_request` (§5.2) |
| AS | `GET /oauth2/jwks` | public | Public keys as a JWK Set (no private key material) |
| AS | `POST /oauth2/keys/rotate` | public (demo) | Generates a new key pair, publishes and activates it, answers `{"kid": "..."}` |
| RS | `GET /api/hello` | Bearer token | `{"message": "Hello, <sub>"}`, or `401` with `WWW-Authenticate` (RFC 6750) |
| RS | `GET /.well-known/oauth-protected-resource` | public | RFC 9728 metadata, served by Spring Security 7 (ADR-13) |

Tokens carry `alg` and `kid` in the header, and `iss`, `sub`, `aud`, `iat`, `exp`, `jti` as claims
(ADR-07).

## Prerequisites

- To run the services: Docker with Compose v2.
- To run the tests, or the services without Docker: JDK 25. Maven is not needed, each project
  ships the Maven wrapper.
- For the end-to-end demo: Postman (or `curl`).

## Build and run

With Docker only (no local JDK needed), from the repository root:

```sh
docker compose up --build
```

The authorization server listens on `http://localhost:9000`, the resource server on
`http://localhost:8080`. To shorten the token lifetime (e.g. to demonstrate expiry):

```sh
AUTHSERVER_TOKEN_TTL=30s docker compose up --build        # bash
$env:AUTHSERVER_TOKEN_TTL="30s"; docker compose up --build # PowerShell
```

The resource server tolerates 60 seconds of clock skew, so an expired token is only rejected
about one minute after its `exp`.

Without Docker, start each service from its own directory, the authorization server first
(`mvnw.cmd` on Windows):

```sh
cd authorization-server && ./mvnw spring-boot:run
cd resource-server && ./mvnw spring-boot:run
```

### Configuration

| Property | Default | Notes |
|---|---|---|
| `authserver.token.issuer` (AS) / `spring.security.oauth2.resourceserver.jwt.issuer-uri` (RS) | `http://localhost:9000` | Logical identifier, must be identical on both sides (ADR-11) |
| `authserver.token.audience` (AS) / `spring.security.oauth2.resourceserver.jwt.audiences` (RS) | `hello-api` | Must be identical on both sides |
| `authserver.token.ttl` (AS) | `5m` | Token lifetime |
| `spring.security.oauth2.resourceserver.jwt.jwk-set-uri` (RS) | `http://localhost:9000/oauth2/jwks` | Overridden in Compose with the service name |

Any property can be overridden by an environment variable (Spring Boot relaxed binding, e.g.
`AUTHSERVER_TOKEN_TTL`). The authorization server refuses to start if a token property is missing
or invalid.

## Run the tests

From `authorization-server/` or `resource-server/`:

```sh
./mvnw -B verify
```

- Authorization server: unit tests with a fixed `Clock` (claims, expiry, key rotation, no private
  key material in the JWK Set) and MockMvc tests of the HTTP contract.
- Resource server, on two levels: access rules with mocked authentication, then real validation
  with genuinely signed JWTs and a fake JWKS server (tampered signature, wrong `iss` or `aud`,
  expired, missing `exp`, `alg: none`, HS256, unknown `kid` → JWKS reload).

See ADR-15 for the full testing strategy.

## Quick check with curl

With both services running:

```sh
# Token for alice, then call the secured endpoint
TOKEN_A=$(curl -s -d subject=alice http://localhost:9000/oauth2/token \
  | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
curl -s -H "Authorization: Bearer $TOKEN_A" http://localhost:8080/api/hello   # Hello, alice

# No token: 401 with a WWW-Authenticate header
curl -si http://localhost:8080/api/hello | head -n 1

# Rotate the key, then a token signed with the new key is accepted, and so is the old one
curl -s -X POST http://localhost:9000/oauth2/keys/rotate
TOKEN_B=$(curl -s -d subject=bob http://localhost:9000/oauth2/token \
  | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
curl -s -H "Authorization: Bearer $TOKEN_B" http://localhost:8080/api/hello   # Hello, bob
curl -s -H "Authorization: Bearer $TOKEN_A" http://localhost:8080/api/hello   # Hello, alice
```

## End-to-end demo with Postman

The collection [`postman/mini-oauth2.postman_collection.json`](postman/mini-oauth2.postman_collection.json)
replays the whole scenario against the running services. Base URLs and subjects are collection
variables; tokens and key ids are passed between requests by the test scripts.

1. Start the services: `docker compose up --build`.
2. In Postman, *Import* the collection file.
3. Run folders 1 to 4 with the *Collection Runner* (or send the requests one by one). Each folder
   is self-contained and can also be run on its own: a folder that needs a token issues a fresh
   one first, so no stale token is reused after a restart or an expiry.

| Folder | What it shows |
|---|---|
| 1. Keys | The JWK Set contains RSA public keys only, no private parameter |
| 2. Nominal | Token for `alice` (RFC 6749 §5.1 response, `no-store`, RS256 with a `kid`) → `Hello, alice` |
| 3. Rejections | No subject → `400 invalid_request`; no token → `401`; forged token (subject changed to `admin`, original signature kept) and non-JWT token → `401 invalid_token` |
| 4. Key rotation | Rotate → both keys published → token for `bob` carries the new `kid` → `Hello, bob`; the token signed with the previous key → still `Hello, alice` |

Folder 5 (expiry) is manual: restart with `AUTHSERVER_TOKEN_TTL=30s` (see above), send its first
request, wait about 90 seconds (lifetime + 60 s of clock skew), then send the second one. Sent too
early, its first test fails and tells how long to wait.

The runtime variables (tokens, key ids) start empty in the versioned file: do not export the
collection back with their values.

## Repository layout

```
authorization-server/   Spring Boot project (own Maven wrapper, Dockerfile)
resource-server/        Spring Boot project (own Maven wrapper, Dockerfile)
docs/conception.md      Design decisions (ADRs) and known limitations
postman/                End-to-end demo collection
docker-compose.yml      Starts both services
```

Code is organised by feature, layered inside: e.g. `token/` holds the token controller and
service, with `dto/`, `model/` and `exception/` sub-packages; `config/` only holds cross-cutting
configuration.

## Known limitations

Deliberate simplifications, acceptable for a demo and **not** for production (details in
[Known limitations](docs/conception.md#known-limitations)):

- Anyone can obtain a token for any subject.
- The key rotation endpoint is unprotected, and each call grows the JWK Set.
- Signing keys live in memory and are lost when the authorization server restarts.
- Tokens cannot be revoked; only their short lifetime limits the risk.
- Old keys are never retired from the JWK Set.
- No continuous integration: the tests are only run locally.

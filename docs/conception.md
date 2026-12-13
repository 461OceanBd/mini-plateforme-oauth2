# Design – Mini OAuth 2.0 platform

This document records the design decisions taken before implementation, and refined while
implementing, together with the alternatives that were considered and why they were rejected.
Each section is a lightweight ADR (Architecture Decision Record): the decision, the alternatives,
and why.

## Problem statement

Two Spring Boot REST APIs:

- an **Authorization Server (AS)** that issues signed JWTs; a client obtains a token with a
  `POST` request carrying a *subject* parameter;
- a **Resource Server (RS)** that exposes a secured *Hello World* endpoint and validates the
  tokens issued by the AS.

To simulate key rotation, the RS must also accept a token signed with a **new key**, without the
AS implementing a complete rotation mechanism. The end-to-end demo is done with Postman.

---

## ADR-01 – Overall posture: minimal and justified

**Decision.** Implement exactly what the brief asks for, nothing more, and document every
simplification explicitly (see [Known limitations](#known-limitations)).

**Alternatives.**
- *Standards-first*: follow OAuth 2.0 RFCs as closely as possible (custom grant type, discovery
  metadata…), even where it departs from the brief.
- *Show-case*: add client authentication, full key lifecycle, observability…

**Why.** The project is a discussion starter. A small code base where every line can be explained
is worth more than a large one. Out of scope: user authentication, consent, refresh tokens,
revocation, client management, scopes, scheduled key rotation and key retirement.

## ADR-02 – Token issuance is anonymous

**Decision.** Anyone can call the token endpoint and obtain a token for any subject.

**Alternatives.** Require client authentication (`client_id`/`client_secret`, as in the
`client_credentials` grant) and pass the subject as a parameter.

**Why.** It is the literal reading of the brief. **Consequence:** in a real system this would let
anyone impersonate anyone; this is the first limitation documented.

## ADR-03 – The RS validates tokens locally

**Decision.** The RS verifies the JWT signature and claims itself, using the AS public keys. It
never calls the AS per request.

**Alternatives.** Token introspection (RFC 7662): the RS asks the AS whether each token is valid.

**Why.** The brief asks for *signed JWTs* that the RS must *verify*; local validation is what makes
self-contained tokens and key rotation meaningful. It also keeps the RS available when the AS is
down (as long as keys are cached). **Consequence:** a token cannot be revoked before it expires,
hence short lifetimes (ADR-05).

## ADR-04 – Authentication only, no scopes

**Decision.** Any valid token grants access to Hello World (`GET /api/hello`, answering
`{"message": "Hello, <sub>"}`). Missing or invalid token →
`401 Unauthorized` with a `WWW-Authenticate` header (RFC 6750). The response is personalised with
the token subject (`Hello, alice`), which proves the RS actually read the validated token.

**Alternatives.** Require a scope (e.g. `hello.read`) and answer `403 Forbidden` when it is
missing.

**Why.** Scopes are not in the brief and would require the AS to decide which scopes to grant. The
401 vs 403 distinction remains a discussion topic.

## ADR-05 – Token endpoint contract: simple request, standard response

**Decision.**
- Request: `POST /oauth2/token`, `application/x-www-form-urlencoded`, single parameter `subject`.
  Any other content type is answered with `415`.
- Success: RFC 6749 §5.1 JSON body (`access_token`, `token_type: Bearer`, `expires_in`) with
  `Cache-Control: no-store` and `Pragma: no-cache`.
- Error: RFC 6749 §5.2 (`400`, `{"error": "invalid_request", "error_description": "..."}`) when the
  subject is missing, blank or repeated (§3.2), or sent in the URL. The servlet API merges query
  and body parameters, so the URL case is rejected explicitly rather than silently accepted. The
  subject is otherwise taken as is (no trimming).
- Lifetime: short and configurable (5 minutes by default).
- Issuer, audience and lifetime are configuration values (`authserver.token.*`), checked at
  start-up.

**Alternatives.**
| Option | Rejected because |
|---|---|
| Fully custom endpoint (free-form request and response) | Looks nothing like OAuth 2.0 for no benefit |
| OAuth 2.0 façade (`/oauth2/token` with an invented `grant_type`) | Invents a grant type that must be justified, adds no value |
| JSON body | Not the OAuth 2.0 token endpoint convention |
| Query string | The subject would appear in URLs and access logs |

**Why.** The request stays faithful to the brief, while the response is what any OAuth 2.0 client
expects, at almost no cost.

## ADR-06 – Signing algorithm: RS256

**Decision.** Tokens are signed with RS256. The RS **enforces** the expected algorithm and never
trusts the `alg` header of the token.

**Alternatives.**
- *HS256*: a shared secret lets the RS forge tokens, makes rotation a secret-distribution problem
  and leaves nothing to publish as a JWKS.
- *ES256*: equally valid (smaller keys), slightly less ubiquitous.

**Why.** Asymmetric signing is required by local validation and key rotation: only the AS can sign,
anyone can verify. Enforcing the algorithm protects against `alg: none` and algorithm-confusion
attacks (RS256 → HS256 using the public key as an HMAC secret).

## ADR-07 – Token content and validation rules

**Decision.**
- Header: `alg`, `kid`.
- Claims: `iss`, `sub`, `aud`, `iat`, `exp`, `jti`.
- The RS checks: signature, `exp` (required, 60-second clock-skew tolerance, Spring Security's
  default), `iss`, `aud` and `sub` (required, not blank). Issuer and audience are configuration
  values. `exp` is required explicitly: Spring Security only checks it when present, so a token
  without it would never expire. `sub` is required explicitly too: Spring Security does not check
  it at all, so a token without it would be accepted with no identity behind it.
- `iat` and `jti` are issued but not checked by the RS: nothing in the RS uses them.

**Alternatives.** The full RFC 9068 profile (`typ: at+jwt`, `client_id`): `client_id` makes no
sense without client authentication (ADR-02). A bare `sub`/`iat`/`exp` token: the RS could not
check who issued it nor for whom.

**Why.** `aud` prevents a token issued for another service trusting the same AS from being
accepted here — cheap, and good practice even with a single RS.

## ADR-08 – Public key distribution: dynamic JWKS

**Decision.** The AS publishes its public keys as a JWK Set. The RS is configured with the JWKS URL,
caches the keys and reloads them when it meets an unknown `kid`.

**Alternatives.** Static public keys in the RS configuration: no network dependency, but every new
key requires reconfiguring and redeploying the RS.

**Why.** This is the standard mechanism that lets several keys be valid at the same time, and it is
what makes rotation transparent for the RS.

## ADR-09 – Key rotation simulation

**Decision.** The AS exposes a demo-only rotation endpoint that generates a new RSA key pair,
publishes it in the JWKS and uses it for signing from then on. Previous keys remain published so
that tokens already issued stay valid. Private keys live in memory and are generated at start-up.

Contract: `POST /oauth2/keys/rotate`, no body, answers `200` with `{"kid": "<new key id>"}` so that
the demo can check that the next token carries the new `kid`. The new key is published before it
becomes active, so no token is ever signed with a key missing from the JWKS. Unlike a production
rotation, it is not pre-published ahead of use: activating it immediately is precisely what makes
the RS meet an unknown `kid` and reload the JWKS.

Target scenario: token A (key 1) → 200; rotate; token B (key 2, new `kid`) → 200, the RS reloads
the JWKS on its own; token A → still 200.

**Alternatives.**
| Option | Rejected because |
|---|---|
| Two keys from start-up (current + next), configuration selects the signing key | Simple and close to real pre-publication, but the RS already knows both keys: reload on unknown `kid` is never exercised |
| New key on each AS restart | Old tokens become invalid: not a clean rotation |
| Keys in a PKCS12 keystore | Persistent and realistic, but requires a secret in the repository or a generation step |

**Why.** It demonstrates everything the brief asks for on the RS side, while staying far from a
complete rotation mechanism (no scheduling, no key retirement). **Consequences:** the rotation
endpoint is unprotected; keys are lost when the AS restarts.

## ADR-10 – Repository layout: two independent projects, no shared code

**Decision.** One repository containing two independent Maven projects, `authorization-server/`
and `resource-server/`, each with its own build. No shared module.

**Alternatives.** A multi-module build with a parent POM (one command, aligned versions); a
`common` module for constants; two repositories.

**Why.** The only contract between the services is HTTP: the JWKS and the JWT format. A shared
module would couple them at compile time and contradict the idea of an RS able to validate tokens
from any compliant AS. The RS only knows three configuration values: JWKS URL, issuer, audience.

## ADR-11 – Runtime: Docker Compose, issuer as a logical identifier

**Decision.** A `docker-compose.yml` at the root starts both services (one Dockerfile each).

**Consequence.** Postman reaches the AS through `localhost`, while the RS reaches it through the
Compose service name. Therefore `iss` is a **configured logical identifier**, identical on both
sides, and the RS receives the JWKS URL explicitly instead of discovering it from the issuer.
In Compose, only that URL is overridden
(`SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_JWKSETURI=http://authorization-server:9000/oauth2/jwks`):
the network address of the AS changes, its identity does not.
No placeholder is needed in `application.properties`: Spring Boot's relaxed binding lets an
environment variable override any property (upper case, `.` replaced by `_`, `-` removed), so the
properties file holds the defaults for a local run and Compose overrides them.

**Details.**
- *Multi-stage images*: each image is built from sources with the Maven wrapper on a JDK image,
  and runs on a JRE image as a non-root user. A fresh clone only needs Docker; the runtime image
  carries neither Maven nor sources. A BuildKit cache mount keeps the Maven repository between
  builds. Each build context is the service's own directory, so nothing is shared (ADR-10).
  Rejected: copying a jar built on the host (two commands, host-dependent result); Cloud Native
  Buildpacks (no Dockerfile, but more opaque); extracting the Spring Boot jar layers (better layer
  caching, not needed for a demo).
- *No tests in the image build* (`-DskipTests`): they run with `./mvnw verify` (ADR-15);
  running them again on every image build would only slow it down.
- *Start order only*: `depends_on` without a health check. The RS fetches the JWK Set lazily, on
  the first request, so it starts without the AS. A request sent while the AS is still starting
  gets a 401; it succeeds once the AS is up. A health check would need Actuator or `curl` in the
  image.
- The token lifetime can be shortened for the expiry demo (`AUTHSERVER_TOKEN_TTL=30s docker
  compose up`). The variable is passed through only when set, so the default stays in one place,
  `application.properties`.

## ADR-12 – AS implementation: lightweight, on Spring Security building blocks

**Decision.** Spring Web plus the JOSE support of Spring Security (`spring-security-oauth2-jose`:
`JwtEncoder`, `JWKSource`, backed by Nimbus).

**Alternatives.**
- *Spring Authorization Server*: the official framework, with JWKS and key sources out of the box.
  But the required contract (anonymous `POST` with a subject) is not a standard grant: it would
  need a custom grant type (authentication converter + provider) and a lot of configuration that
  adds little here.
- *Third-party JWT library* (e.g. jjwt): ignores the Spring Security abstractions, while Nimbus is
  already used on the RS side.

**Why.** The contract is fully under control, the code is short and every part can be explained,
and Spring Security APIs are still used.

**Details.**
- Spring Security is nevertheless enabled on the AS, with an explicit filter chain: the public
  endpoints are `permitAll`, everything else is denied; the API is stateless and uses no cookies,
  so CSRF protection is disabled. The intent "public on purpose" is written in code rather than
  implied by the absence of security, and default security headers come for free. The default
  in-memory user is excluded, since the AS has no user accounts.
- Keys are 2048-bit RSA keys; the key id (`kid`) is the RFC 7638 thumbprint of the public key,
  so it is unique and derived from the key itself.
- The key manager is the only component holding private keys. It acts as the `JWKSource` of the
  encoder: the private key is handed over only at signing time, never exposed to callers.

## ADR-13 – RS implementation: Spring Boot resource server support

**Decision.** `spring-boot-starter-oauth2-resource-server`, with an explicit `jwk-set-uri`, RS256
enforced, and issuer, expiry, audience and subject validators.

The decoder is configured with Spring Boot properties only
(`spring.security.oauth2.resourceserver.jwt.*`: `jwk-set-uri`, `issuer-uri`, `audiences`,
`jws-algorithms=RS256`, the latter being the default but stated explicitly). Two points matter:
- `issuer-uri` set **alone** would trigger OpenID discovery at start-up, which the AS does not
  support. Combined with `jwk-set-uri`, it only validates `iss`; a test checks that the JWKS is
  the only URL ever requested.
- Two extra `OAuth2TokenValidator<Jwt>` beans require `exp` and a non-blank `sub` (ADR-07);
  Spring Boot adds them to the validators built from the properties.

Spring Security 7 also serves an anonymous RFC 9728 metadata document at
`/.well-known/oauth-protected-resource`, advertised in the `WWW-Authenticate` header of 401
responses. It cannot be disabled without working against the framework, and it only describes the
resource (no keys, no token data), so it is kept and covered by a test.

The Hello World controller has no service layer, unlike the AS features: it only reads the subject
of the already validated token, so a service would hold no logic (ADR-01).

**Alternatives.**
- A hand-written filter: reimplements, less safely, what the framework already provides (Bearer
  extraction, RFC 6750 errors, JWKS caching and refresh).
- An explicit `JwtDecoder` bean: every rule visible in code, but it rewrites what the
  auto-configuration already does; the level 2 tests (ADR-15) prove the effect of each property.

## ADR-14 – Build and versions

**Decision.** Maven 3.10.2 (wrapper in each project), Spring Boot 4.2.0 and Java 25 (LTS).

**Alternatives.** Gradle (more concise, faster); Spring Boot 3.5 and Java 21 (previous generation).

## ADR-15 – Testing strategy

**Decision.**
- **AS** – unit tests with a fixed `Clock` (claims, expiry, unique `jti`, `kid` of the active key);
  key management tests (rotation changes the `kid`, old keys stay published, **the JWKS never
  exposes private key material**); MockMvc tests of the HTTP contract (§5.1 and §5.2 formats,
  `no-store`, 400).
- **RS**, on two levels:
  1. access rules with MockMvc and `spring-security-test`'s `jwt()` (no token → 401, token → 200
     with the subject);
  2. **real validation**: genuinely signed JWTs and a JWKS served by a fake HTTP server
     (OkHttp `MockWebServer`) — tampered signature, unpublished key, wrong `iss`, wrong or missing
     `aud`, missing or blank `sub`, expired, missing `exp`, `alg: none` and HS256 → 401; expired within the clock skew → 200;
     unknown `kid` → exactly one JWKS reload → 200, and the old key still works.

**Why.** Level 1 only tests the access rules, because `jwt()` bypasses decoding. Level 2 tests
*our* validation configuration, including rotation, automatically.

## ADR-16 – End-to-end demo

**Decision.** A versioned Postman collection (variables and test scripts) replays the full
scenario manually. There is no CI pipeline: the tests run locally with `./mvnw -B verify` in each
project.

**Details.** The collection lives in `postman/`, as a single Postman v2.1 file: base URLs are
collection variables rather than a separate environment file, since Compose and a local run use the
same ports. Folders 1 to 4 (keys, nominal, rejections, rotation) run in order with the Collection
Runner, or one by one: each folder that needs a token issues it first, because the Postman app
keeps collection variables between runs and a stored token goes stale when the AS restarts (keys
in memory) or the token expires. The expiry scenario is a separate, manual folder: it needs a shortened lifetime and a wait
of about 90 seconds (lifetime plus the 60-second clock skew of ADR-07), too long for a routine run.

**Alternatives.** Running the collection with Newman, or a Java end-to-end test starting both
services (e.g. Testcontainers): more automation, more moving parts. A GitHub Actions workflow
running `./mvnw -B verify` in both projects on every push was planned as an optional extra and
left out for lack of time.

---

## Known limitations

These are deliberate simplifications, acceptable for a demo and **not** for production:

- Anyone can obtain a token for any subject (ADR-02).
- The key rotation endpoint is unprotected (ADR-09). Besides letting anyone switch the signing key,
  each call generates a 2048-bit RSA key and grows the JWKS without bound: a denial-of-service
  surface (CPU, memory, JWKS size).
- Signing keys live in memory and are lost when the AS restarts (ADR-09).
- Tokens cannot be revoked; only their short lifetime limits the risk (ADR-03, ADR-05).
- Old keys are never retired from the JWKS (ADR-09).
- No continuous integration: the tests are only run locally (ADR-16).

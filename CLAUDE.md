# CLAUDE.md

Project rules for Claude Code. Personal working rules live in `CLAUDE.local.md` (not versioned).

## Project

A mini OAuth 2.0 platform built for a technical interview: two independent Spring Boot REST APIs.

- `authorization-server/` (port 9000) – issues RS256-signed JWTs for a subject, publishes its
  public keys as a JWK Set, simulates key rotation.
- `resource-server/` (port 8080) – exposes a secured Hello World endpoint, validates tokens
  locally against the JWK Set.

The design is settled and documented in [`docs/conception.md`](docs/conception.md) (ADR-01 to
ADR-16). **Read it before changing behaviour.** Do not contradict an ADR silently: if a change
requires departing from one, explain the alternatives and ask first, then update the ADR.

Guiding principle (ADR-01): minimal and justified. Implement what is needed, nothing more, and
document every deliberate simplification under "Known limitations".

## Architecture rules

- The two services share **no code** (ADR-10). Their only contract is HTTP: the JWK Set and the
  JWT format. Never introduce a shared module or a compile-time dependency between them.
- Authorization server: lightweight, built on Spring Security JOSE building blocks (`JwtEncoder`,
  `JWKSource`, Nimbus) — not Spring Authorization Server (ADR-12).
- `SigningKeyManager` is the **only** component allowed to hold private keys. Never add a method
  that returns private key material.
- Resource server: `spring-boot-starter-oauth2-resource-server` with an explicit `jwk-set-uri`,
  RS256 enforced, and issuer, expiry and audience validation (ADR-13).
- **Package by feature, layered inside**, under `fr.rmrtechs.oauth2.<service>`: one package per
  feature (e.g. `key`, `token`) holding its controller and service at its root, with
  sub-packages `dto` (HTTP DTOs), `model` (service-level types) and `exception` (exceptions and
  their `@RestControllerAdvice`) when needed; `config` only for cross-cutting configuration. Inside a feature,
  layers stay separate: the controller only handles HTTP and delegates to the service, the service
  knows neither HTTP nor DTOs, errors are rendered by a `@RestControllerAdvice` scoped to its
  controller. Keep feature-internal classes package-private where the package layout allows it.

## Code conventions

- Java 25, Spring Boot 4.2, Maven wrapper in each project.
- Constructor injection with Lombok `@RequiredArgsConstructor` on `private final` fields. No field
  injection. Lombok is declared in `annotationProcessorPaths` (required since JDK 23).
- Controllers: class-level `@RequestMapping(BASE_PATH)`, the rest of the path in the method
  mapping. Paths are `public static final` constants of the controller, reused by
  `SecurityConfig` so that a route and its security rule cannot drift apart.
- Security configuration is explicit: public endpoints are listed as `permitAll`, everything else
  is `denyAll` (authorization server) or `authenticated` (resource server).
- Javadoc explains **why**, and references the relevant ADR when a choice is not obvious.
- Code, identifiers, comments, documentation and commit messages are in **English**.

## Testing

- Every behaviour is covered by a test. A change is not done until
  `./mvnw -B verify` passes in each affected project.
- Time-dependent logic uses an injected `java.time.Clock`; tests use a fixed clock, never sleeps.
- Web tests use `MockMvcTester` with AssertJ; full-context tests (`@SpringBootTest`) when the
  security configuration is part of what is tested.
- Security properties are tested explicitly (e.g. no private key parameter in the JWK Set,
  rejected tokens on the resource server).
- Report test results exactly as they are, including failures and skipped tests.

## Security rules

- Never log, print or commit tokens, private keys or secrets.
- No secret in the repository: keys are generated in memory (ADR-09). Sensitive files (`.env*`,
  `*.pem`, `*.key`, `*.p12`, `*.jks`, `application-local.*`) are git-ignored and blocked for
  Claude in `.claude/settings.json`.
- Never send personal information (names, e-mail, domain, project details) to external services.
- Destructive git commands, `git push` and forced `git add` are denied in `.claude/settings.json`;
  `git commit` always requires confirmation. These rules match command prefixes: do not try to
  work around them with equivalent variants.

## Git

- Never commit unless explicitly asked. Show `git status` before committing.
- Conventional Commits in English, scoped by service when relevant, e.g.
  `feat(authorization-server): ...`, `test(resource-server): ...`, `docs: ...`, `chore: ...`.
- `docs/private/` and `CLAUDE.local.md` must never be versioned.
- `.gitattributes` keeps `mvnw` and `*.sh` in LF (they run in Linux containers).

## Commands

Run from inside `authorization-server/` or `resource-server/`:

```sh
./mvnw -B verify            # build + all tests
./mvnw -B test              # tests only
./mvnw spring-boot:run      # run the service locally
```

From the repository root (once available): `docker compose up --build`.

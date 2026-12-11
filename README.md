# Mini OAuth 2.0 platform

Two Spring Boot REST APIs exploring the basics of OAuth 2.0 and JWT:

- **Authorization Server** (`authorization-server/`) – issues RS256-signed JWTs for a given
  subject and publishes its public keys as a JWK Set. A demo endpoint simulates key rotation.
- **Resource Server** (`resource-server/`) – exposes a secured *Hello World* endpoint and validates
  the tokens locally, including tokens signed with a newly rotated key.

> 🚧 Work in progress – the sections below will be completed as the implementation progresses.

## Architecture

```
            POST subject                 GET hello (Bearer JWT)
 Postman ───────────────▶ Authorization   Postman ─────────────▶ Resource
                          Server                                  Server
                            ▲                                       │
                            └────────── GET JWKS (public keys) ─────┘
```

The two services share no code: their only contract is HTTP (the JWK Set and the JWT format).
Design decisions and rejected alternatives are documented in [docs/conception.md](docs/conception.md).

## Prerequisites

_To be completed._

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

## Run the tests

_To be completed._

## End-to-end demo with Postman

_To be completed._

## Known limitations

This project deliberately simplifies several aspects; see
[Known limitations](docs/conception.md#known-limitations).

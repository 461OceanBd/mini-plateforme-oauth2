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

_To be completed._

## Run the tests

_To be completed._

## End-to-end demo with Postman

_To be completed._

## Known limitations

This project deliberately simplifies several aspects; see
[Known limitations](docs/conception.md#known-limitations).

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

## Known limitations

This project deliberately simplifies several aspects; see
[Known limitations](docs/conception.md#known-limitations).

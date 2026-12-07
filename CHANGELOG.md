# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- The product name is Home. Root identities use `name@home`.
- Private workspace packages move from `@athome/*` to `@home/*`. Published packages stay `@ao3575911/protocol` and `@ao3575911/sdk`.
### Added

- Mesh capability offers (`mco-offer/v1`). A root key signs the calls one service accepts and which other services those calls may delegate to. Authorization matches method, path, and permission together, so two calls may share a route when their permissions differ. Publish rejects a second call with the same method, path, and permission. The offer is a manifest claim (`mco.offer`); `mco.published` and `mco.retired` are appended to the event log. Routes: `GET /identities/:id/mco`, `POST /identities/:id/mco`, `POST /identities/:id/mco/authorize`, `POST /identities/:id/mco/:serviceId/retire`. Existing manifest, token, request, and mutation-authorization formats are unchanged. See [MCO offer v1](docs/specs/mco-offer-v1.md).

### Fixed

- Registry event responses accept `recovery.method.registered` and `identity.recovered`, which the protocol already records.

## [0.4.0] - 2026-10-26

### Added

- `examples/tour.ts`, terminal recordings in `docs/assets/`, `npm run stress` and [stress results](docs/stress-results.md).
- CI workflow with a required `test` job (Prettier, offline link check, typecheck, tests, audit, builds), CodeQL, Dependabot for npm and GitHub Actions, and label sync from `.github/labels.yml`.
- Tag-triggered Release workflow: publishes `@ao3575911/protocol` and `@ao3575911/sdk` to npm through trusted publishing with provenance, then creates the GitHub release from this file. Manual-dispatch Release Please proposes the next version.
- Compiled `dist/` builds for `@ao3575911/protocol` and `@ao3575911/sdk`.
- `AGENTS.md`, `CODE_OF_CONDUCT.md`, Copilot instructions and `.github/settings.yml`.
- A1 identity/trust boundary packages (provisional): `@home/identity-core`, `@home/creator-proof`, `@home/registry-client`, and `@home/cli`, with JSON schemas under `schemas/` and migration notes in `docs/migration/a1-identity-trust-consolidation.md`.
- `CHANGELOG.md`, `CONTRIBUTING.md` (Conventional Commit and PR-title conventions, label taxonomy), and `.github/labels.yml`.
- `Dependency Review` GitHub Actions workflow for pull requests.

### Changed

- Dependencies: `lucide-react` 1.65, `autoprefixer` 10.6.2, `postcss` 8.5.x and Next.js 16; the web app keeps the webpack builder (`--webpack`) for its custom `extensionAlias`.
- The public packages are named `@ao3575911/protocol` and `@ao3575911/sdk` (previously `@athome/protocol` and `@athome/sdk` inside the workspace; the `athome` npm scope is not available).
- README rewritten as a durable entry point separating the Home protocol implementation from provisional A1 contracts.
- Issue and pull-request templates prompt for taxonomy labels, verification, and security impact.
- The `Verify` workflow is now `CI`, with least-privilege permissions, concurrency control and a job named `test`.
- `docs/operational-gates.md` distinguishes current verification from historical audit context.

### Fixed

- Parallel verification of one signed request could accept it more than once; the nonce check and record now run under a per-nonce lock (#62).
- `LocalJsonStore` no longer fails with `ENOENT` or drops nonces under concurrent writes (#63).
- Missing product name in `SECURITY.md`, the API startup log message, and the web page title.

## [0.3.0] - 2026-05-14

### Added

- `PostgresRegistryBackend` with SQL migrations and a backend parity suite run against memory, local JSON, SQLite and Postgres.
- Namespace lifecycle endpoints: reserve, transfer, recover, suspend and restore.
- `PasskeyKeyCustodyProvider`, an HSM custody interface and a KMS adapter skeleton; `createPasskeyMutationSigner` in the SDK.
- Identity recovery ceremony that produces a signed root-key rotation event.
- Developer playground for signed mutations, ops admin auth and live audit, health and status panels in the web app.

## [0.3.0-alpha2] - 2026-05-14

### Added

- `KeyCustodyProvider` abstraction with a local development provider.
- Root key rotation endpoint and SDK helper.
- External, WebCrypto and root mutation signers.
- SQLite storage backend using `node:sqlite`.
- Next.js web platform wired to the API.

### Security

- Startup fails when `HOME_DEMO_PRIVATE_KEY_EXPORT=true` is set with `NODE_ENV=production`; private keys are never returned in production responses.

## [0.1.0] - 2026-05-13

### Added

- First tagged release: signed identity manifests, capability tokens, signed requests, revocations, Fastify API, SDK and repository governance files.

[Unreleased]: https://github.com/ao3575911/atHome/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/ao3575911/atHome/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ao3575911/atHome/compare/v0.3.0-alpha2...v0.3.0
[0.3.0-alpha2]: https://github.com/ao3575911/atHome/compare/v0.1.0...v0.3.0-alpha2
[0.1.0]: https://github.com/ao3575911/atHome/releases/tag/v0.1.0

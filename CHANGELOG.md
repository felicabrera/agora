# Changelog

All notable changes to ÁGORA are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the version is 0.x, a new feature bumps the minor number and a fix bumps the
patch number. Version 1.0.0 is the v1.0 Lite release.

Each release is the content promoted from `development` to `main`. The version in
`internal/version/VERSION` must match the newest release below; the test suite
checks it.

## [Unreleased]

### Added

- Authentication with the Uruguayan identity card for remote voting
  (`internal/cedula`): the `AGORA-AUTH/v1` challenge and its endpoint, and the
  verification of the signature, the certificate chain to the national root,
  validity, the revocation list and key usage, with attempt limits and nothing
  from the card stored. Off until the authority certificates are configured
  ([#78](https://github.com/felicabrera/agora/pull/78)).
- `internal/election.Decryption`, the rule that makes a result publishable: it
  pins the aggregate by its hash, takes one submission of partial decryptions
  per authority and publishes only through `threshold.Combine` with at least t
  valid proofs. An invalid proof blocks the publication and names the
  authority; combining and publishing is one state transition
  ([#62](https://github.com/felicabrera/agora/pull/62)).
- Verifiable key ceremony for ÁGORA Lite: Feldman commitments and `VerifyShare`
  in `crypto/threshold`, a minimal `Ceremony` interface with a dealer
  implementation in `internal/ceremony` that drops the polynomial after dealing,
  and `agorakit ceremony dealer|verify`, which writes one file per authority
  (share and commitments) plus the public key as one set that appears whole or
  not at all, and checks a share against the commitments ([#63](https://github.com/felicabrera/agora/pull/63)).

### Changed

- The pull request template checks crypto portability and architecture decisions,
  and the README explains how to contribute and promote releases to `main`
  ([#38](https://github.com/felicabrera/agora/pull/38)).
- Documentation and issue templates revised to match the current code
  ([#67](https://github.com/felicabrera/agora/pull/67)).
- Architecture decision 7 describes the two papers the voting machine prints:
  the VVPAT paper with the chosen option, which drops into the sealed box, and
  the voter's receipt with the verification code, from a second printer; the
  two share only the election name ([#64](https://github.com/felicabrera/agora/pull/64)).
- The `codeql.yml` workflow pins its actions by SHA, runs the security-extended
  queries and keeps default setup's job names and categories
  ([#50](https://github.com/felicabrera/agora/pull/50)).
- The `codeql.yml` workflow moves `init` and `analyze` to `github/codeql-action`
  4.39.7, and Dependabot groups `github/codeql-action` so its parts are updated
  together ([#74](https://github.com/felicabrera/agora/pull/74)).

### Fixed

- Dependabot pull requests could never merge: CodeQL default setup skipped them,
  and Trivy, zizmor and Scorecard skipped their uploads, so the "Require code
  scanning results" rule waited forever. All four now analyze and upload on
  Dependabot pull requests ([#50](https://github.com/felicabrera/agora/pull/50)).
- `agorakit ceremony dealer` requires the parent of `--out` to exist and be
  writable only by the operator, opens it
  once and does every check, the staging, the publication and the sync inside
  that open folder, so the system resolves symbolic links and `..` as for any
  other command and a link changed mid-run cannot move the set. It reports
  success only if `--out` leads to the folder it filled. Once the dealer
  succeeds the set survives a crash, provided the parent was already on disk
  ([#65](https://github.com/felicabrera/agora/pull/65)).
- The `Release` workflow returns a published Release to draft when it cannot
  read its tag back after publishing, instead of leaving it public without that
  check ([#51](https://github.com/felicabrera/agora/pull/51)).
- The `Release` workflow retries when it withdraws a Release it could not
  confirm, falls back between returning it to draft and deleting it, and counts
  as deleted a retried delete that answers HTTP 404. A publish that fails also
  tries to withdraw the Release, and the workflow reports an error if it can be
  neither deleted nor returned to draft. In the back-fill pass a failed check
  that a tag is in `main` no longer blocks the version of `main`
  ([#68](https://github.com/felicabrera/agora/pull/68)).
- The architecture document says again that the urn's transfer medium is still
  pending approval in the air-gapped requirements
  ([#68](https://github.com/felicabrera/agora/pull/68)).

## [0.3.0] - 2026-12-21

### Added

- A health contract shared by the backend and the future frontend, in
  `docs/health.md`: `status`, `component`, `version` and `commit`. The backend
  serves it at `/v1/health`, public at `/api/v1/health`; `/health` stays
  ([#59](https://github.com/felicabrera/agora/pull/59)).

### Changed

- Paths and methods the API does not serve return a JSON `404` instead of
  `hello world!` ([#59](https://github.com/felicabrera/agora/pull/59)).

## [0.2.0] - 2026-12-21

### Added

- Ballot types in `crypto/ballot` with their canonical serialization and test
  vectors ([#29](https://github.com/felicabrera/agora/pull/29)).
- A Chaum-Pedersen proof for each partial decryption in `crypto/threshold`,
  verified before the shares are combined ([#32](https://github.com/felicabrera/agora/pull/32)).
- Canonical election manifest v2 in `internal/election`, with channels, polling
  stations, sessions and routes, freezing and `election_id` ([#33](https://github.com/felicabrera/agora/pull/33)).
- Architecture documentation: the Lite, Pro and Urna scopes and nine
  architecture decisions in `docs/architecture.md` ([#28](https://github.com/felicabrera/agora/pull/28)).
- Semantic versioning: the release version in `internal/version/VERSION`,
  embedded at build time, and this changelog ([#41](https://github.com/felicabrera/agora/pull/41)).
- `Release` workflow: when a version reaches `main`, it tags the commit and publishes
  a GitHub Release with that version's section of this changelog
  ([#41](https://github.com/felicabrera/agora/pull/41)). The v0.1.0 back-fill is
  withdrawn, because GitHub refused the workflow token that tag on the older commit;
  releases start at v0.2.0, and the script logs each step
  ([#57](https://github.com/felicabrera/agora/pull/57)).

### Changed

- `/health` returns the release in `version` and the short commit in `commit`;
  the commit used to be in `version` ([#41](https://github.com/felicabrera/agora/pull/41)).
- Architecture decision 8 describes voter authentication with the public
  election link, the cédula and Didit ([#42](https://github.com/felicabrera/agora/pull/42)).
- `SECURITY.md` links the private vulnerability report form ([#44](https://github.com/felicabrera/agora/pull/44)).
- CodeQL runs from the `codeql.yml` workflow (advanced setup) instead of
  GitHub's default setup, on `development` and `main`
  ([a6d1bc4](https://github.com/felicabrera/agora/commit/a6d1bc4),
  [#53](https://github.com/felicabrera/agora/pull/53),
  [#55](https://github.com/felicabrera/agora/pull/55)).
- Trivy, OpenSSF Scorecard and zizmor also upload their code scanning results
  from pull requests, with the same categories as on `development` and tied to
  the pull request's head commit
  ([#45](https://github.com/felicabrera/agora/pull/45),
  [#46](https://github.com/felicabrera/agora/pull/46),
  [#47](https://github.com/felicabrera/agora/pull/47),
  [#48](https://github.com/felicabrera/agora/pull/48)).

## [0.1.0] - 2026-12-14

First versioned release: what `main` runs in production on 2026-12-14.

### Added

- Cryptographic core in `crypto/`: the ristretto255 group behind an interface,
  exponential ElGamal, threshold key sharing and zero-knowledge proofs
  ([#10](https://github.com/felicabrera/agora/pull/10)).
- `agora-api` server skeleton with configuration, structured logging, a health
  endpoint and graceful shutdown, and the `agorakit` CLI with `keygen` and
  `version` ([#10](https://github.com/felicabrera/agora/pull/10)).
- Deploy pipeline: `development` deploys to agora-test and `main` to production
  ([#15](https://github.com/felicabrera/agora/pull/15),
  [#18](https://github.com/felicabrera/agora/pull/18)).
- CI: tests with the race detector, golangci-lint, gosec, govulncheck, zizmor,
  dependency review and CodeQL
  ([#2](https://github.com/felicabrera/agora/pull/2),
  [#8](https://github.com/felicabrera/agora/pull/8),
  [#14](https://github.com/felicabrera/agora/pull/14)); Trivy and OpenSSF
  Scorecard ([#39](https://github.com/felicabrera/agora/pull/39)).
- Security policy, code owners and Dependabot
  ([#2](https://github.com/felicabrera/agora/pull/2),
  [#5](https://github.com/felicabrera/agora/pull/5)).
- Source-available, audit-only, non-commercial license (see `LICENSE`), which
  replaced the AGPL-3.0 license added in
  [#6](https://github.com/felicabrera/agora/pull/6).

### Changed

- The health endpoint is `GET /health` (was `/healthz`), served in production at
  `/api/health` ([#15](https://github.com/felicabrera/agora/pull/15),
  [#22](https://github.com/felicabrera/agora/pull/22)).
- The deploy fills the nginx vhost from secrets, so the internal topology is no
  longer in the public repository
  ([#34](https://github.com/felicabrera/agora/pull/34)).
- CI actions updated by Dependabot
  ([#3](https://github.com/felicabrera/agora/pull/3),
  [#4](https://github.com/felicabrera/agora/pull/4),
  [#12](https://github.com/felicabrera/agora/pull/12),
  [#13](https://github.com/felicabrera/agora/pull/13),
  [#17](https://github.com/felicabrera/agora/pull/17),
  [#21](https://github.com/felicabrera/agora/pull/21),
  [#24](https://github.com/felicabrera/agora/pull/24),
  [#25](https://github.com/felicabrera/agora/pull/25),
  [#26](https://github.com/felicabrera/agora/pull/26),
  [#27](https://github.com/felicabrera/agora/pull/27)).

### Fixed

- CI workflows run on the `development` branch
  ([#14](https://github.com/felicabrera/agora/pull/14)).
- The Next.js pipeline moved to FARO, where the frontend lives
  ([#9](https://github.com/felicabrera/agora/pull/9)).

### Security

- `/health` publishes the build commit instead of the Go toolchain version, and
  the container image is pinned to the Go version in `go.mod`
  ([#31](https://github.com/felicabrera/agora/pull/31)).
- Go 1.26.12 for GO-2026-7052
  ([#35](https://github.com/felicabrera/agora/pull/35)).

[Unreleased]: https://github.com/felicabrera/agora/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/felicabrera/agora/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/felicabrera/agora/compare/f17636e...v0.2.0
[0.1.0]: https://github.com/felicabrera/agora/tree/f17636e7d7473b53a369ae7c51d21bbd1c29624f

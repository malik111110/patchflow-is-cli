# PatchFlow Image Scanner — Implementation Plan

> Tracking document for Phases 2–5 of the native Go image intelligence engine.
> Phase 1 (Foundation) shipped: OCI resolver, layer-aware filesystem, OS
> detection, APK + DPKG catalogers, CycloneDX + PatchFlow-native SBOM, scan /
> sbom / diff commands. See `QUICKSTART.md` for the Phase 1 surface area.

This file is the single source of truth for what is planned, in progress, and
done. Update the status checkboxes as work progresses. Do not delete completed
sections — they are the audit trail of how the engine was built.

Status legend:
- `[ ]` not started
- `[~]` in progress
- `[x]` done / verified

---

## Phase 1 — Foundation (DONE)

Shipped and verified end-to-end against `alpine:3.20`, `debian:bookworm-slim`,
and `alpine:3.19 → alpine:3.20` diff.

- [x] Module scaffold (`go.mod`, cobra root, Makefile, `.goreleaser.yml`,
      distroless `Dockerfile`, `pkg/version`, `internal/exitcode`)
- [x] `internal/model` core types (ImageIdentity, FileEntry, Package,
      LayerProvenance, OperatingSystem, Finding, ScanResult, SBOM)
- [x] `internal/image/resolver` over `go-containerregistry` — registry,
      digest, tarball, OCI-layout, docker-daemon, podman-via-socket
- [x] `internal/filesystem/extractor` — ordered layer application,
      whiteout + opaque-whiteout, symlink resolution, LayerDigest attribution,
      LayerProvenance from config history
- [x] `internal/catalog` — Cataloger interface + osdetect + apk + dpkg
- [x] `internal/sbom/cyclonedx` (official `CycloneDX/cyclonedx-go` 1.6) +
      `internal/output/patchflow` native JSON
- [x] `cmd` — `scan`, `sbom`, `diff` wired into `internal/scan` pipeline
- [x] Verification — `go vet` clean, unit tests for whiteout / apk / dpkg /
      osdetect, e2e vs real images

---

## Phase 2 — Vulnerability DB + Vendor-First Matcher

**Goal:** turn the catalog into explainable, confidence-ranked findings.
"Should this image ship, why, and what is the safest patch path?" becomes
answerable without a single CVE list dump.

**Storage decision (locked):** pure-Go SQLite (`modernc.org/sqlite`) for the
normalized advisory DB; content-addressable layer/SBOM caches stay plain
digest-named files under `.patchflow/cache/`.

### 2.1 SQLite schema + embedded DB layer
- [ ] Add `modernc.org/sqlite` dependency (CGo-free, ≥7 days old release)
- [ ] `internal/vuln/db` — schema migration runner, connection pool, version
      table (`vuln_db_meta` with `schema_version`, `source`, `last_synced_at`)
- [ ] Tables: `vulnerability_sources`, `vulnerabilities`, `affected_packages`
      (per design doc §6 — ecosystem, package_name, distro_name, distro_version,
      introduced_version, fixed_version, affected_range, source_package,
      architecture, status, confidence)
- [ ] Indexes: `(ecosystem, package_name, distro_name, distro_version)`,
      `(vulnerability_id)`, `(package_name, distro_version)`
- [ ] DB location: `{cache_root}/vulndb/sqlite.db`; read-only open in CLI,
      read-write in `pf-db-builder`
- [ ] Unit tests: migration idempotency, insert/query round-trip

### 2.2 Advisory importers (clean-room, from official sources)
Each importer writes into the normalized schema. No reuse of Trivy's DB files.

- [ ] `internal/vuln/db/osv` — OSV JSON feed import (ecosystem + name +
      version ranges); maps to `affected_packages` with ecosystem qualifier
- [ ] `internal/vuln/db/nvd` — NVD CVE API 2.0 importer; CPE-based
      `affected_packages` entries with `confidence=70` (CPE fallback tier)
- [ ] `internal/vuln/db/debian` — Debian Security Tracker import
      (distro_name=debian, per-release status: vulnerable/fixed/ignored)
- [ ] `internal/vuln/db/ubuntu` — Ubuntu OVAL / USN import
      (distro_name=ubuntu, fixed_version from patch notice)
- [ ] `internal/vuln/db/alpine` — Alpine SecDB import
      (distro_name=alpine, fixed_version per release)
- [ ] Common importer interface: `Import(ctx, src Source, db *DB) (Stats, error)`
- [ ] `cmd/pf-db-builder` — standalone binary that runs all importers and
      writes the SQLite DB; flags for `--source`, `--since`, `--dry-run`
- [ ] Importer unit tests against fixture JSON/XML (no network in CI)

### 2.3 Version comparison engine
Per-ecosystem comparators behind one interface. Boring and critical.

- [ ] `internal/vuln/version` — `Comparator` interface
      (`Compare(a, b string) int`, `InRange(version, affectedRange string) bool`)
- [ ] Debian/Ubuntu: dpkg version comparison algorithm
- [ ] Alpine: apk version comparison (`apk version` semantics)
- [ ] RPM: `rpmvercmp` (forward-looking — used in Phase 3+)
- [ ] npm/Python/Java/Go/Rust: semver / PEP 440 / Maven / Go module semver /
      Cargo semver (used in Phase 3)
- [ ] Unit tests: each comparator with edge cases (epochs, revisions,
      pre-release suffixes, backport suffixes like `+deb12u4`)

### 2.4 Vendor-first matching engine
The differentiator. Expose the match decision, never silently assert.

- [ ] `internal/vuln/matcher` — `VulnerabilityMatcher` interface
- [ ] Match order: vendor-exact → OSV-exact → source-package → CPE-fuzzy →
      binary-fingerprint (last one stubbed for now)
- [ ] Confidence scoring per design doc §7:
      `100` vendor advisory exact, `95` OSV exact, `85` source-package exact,
      `70` CPE exact no distro confirmation, `50` fuzzy, `<50` audit-only
- [ ] `MatchResult` struct with `MatchType`, `Confidence`, `Evidence[]`,
      `FixAvailable`, `FixedVersion`, `Reason`
- [ ] Deduplication: same (vuln_id, package, distro) keeps highest confidence
- [ ] Integration: wire matcher into `internal/scan` pipeline after cataloging
- [ ] Unit tests: each match tier with synthetic advisory + package fixtures
- [ ] Integration test: scan `alpine:3.20` with a small fixture DB and assert
      explainable findings with confidence + evidence

### 2.5 Finding normalization + output
- [ ] Project `MatchResult` → `model.Finding` (already declared in Phase 1)
      with `MatchType`, `Confidence`, `Evidence`, `LayerDigest`,
      `LayerCreatedBy`, `Recommendation`
- [ ] `scan` command: surface findings in table + JSON output; add
      `--severities` filter and `--fail-on` threshold flag
- [ ] Exit codes: return `exitcode.FindingsFound` when blocking findings
      exceed threshold (CI/CD gate behavior)
- [ ] `explain` subcommand: `patchflow-image-scanner explain CVE-XXXX --image`
      shows why it matched, confidence, fix path

### 2.6 DB sync UX
- [ ] `vulndb sync` subcommand — pulls latest advisories into local SQLite
- [ ] `vulndb status` — shows source versions, last sync, record counts
- [ ] Cache key in `ScanResult.Scanner` now includes `VulnDBVersion` so
      cached results invalidate on DB update

### Phase 2 exit criteria
- [ ] `scan alpine:3.20` produces confidence-ranked findings with evidence
      and fix versions, sourced from Alpine SecDB + OSV
- [ ] `scan debian:bookworm-slim` produces findings from Debian Security
      Tracker + OSV, distro-aware (no false positives from wrong distro)
- [ ] `explain CVE-XXXX --image alpine:3.20` prints the match reasoning
- [ ] `vulndb sync` builds a local SQLite DB from official sources
- [ ] All comparators and matchers have unit tests; `go vet` + `go test` green

---

## Phase 3 — Language Package Catalogers

**Goal:** cover the ecosystems that dominate modern backend container images.
Focus on containers actually used in production, not every language on earth.

### 3.1 Cataloger interface extensions
- [ ] Confirm `Cataloger` interface from Phase 1 needs no changes (it should
      already be sufficient — `Match` + `Catalog`)
- [ ] Add shared helpers in `internal/catalog` for reading lockfiles and
      walking `node_modules` / site-packages with layer attribution

### 3.2 npm
- [ ] `internal/catalog/npm` — parse `package-lock.json` (v2/v3 lockfile
      format) and `node_modules/*/package.json`
- [ ] PURL: `pkg:npm/{name}@{version}`
- [ ] Layer attribution: lockfile layer for declared deps, installed-file
      layer for transitive
- [ ] Unit tests with fixture lockfiles

### 3.3 Python
- [ ] `internal/catalog/python` — parse `*.dist-info/METADATA` and
      `*.egg-info/PKG-INFO` under site-packages; `requirements.txt` as a
      fallback for declared deps
- [ ] PURL: `pkg:pypi/{name}@{version}` (normalize per PyPI naming rules)
- [ ] Unit tests with a fake site-packages tree

### 3.4 Java (JAR metadata)
- [ ] `internal/catalog/java` — read `pom.properties` from inside JAR/WAR/EAR
      (`META-INF/maven/{group}/{artifact}/pom.properties`)
- [ ] Walk `.jar`/`.war`/`.ear` files in the filesystem view; nested JARs
      (fat jars) handled with a bounded recursion depth
- [ ] PURL: `pkg:maven/{group}/{artifact}@{version}`
- [ ] Unit tests with a fixture JAR containing `pom.properties`

### 3.5 Go
- [ ] `internal/catalog/go` — parse `go.mod` for declared modules; parse
      build info embedded in Go binaries (`runtime/debug.ReadBuildInfo()`-
      equivalent: parse the `go1.x ... module ...` build-info blob)
- [ ] PURL: `pkg:golang/{module}@{version}`
- [ ] Unit tests with a fixture binary containing build info

### 3.6 Rust
- [ ] `internal/catalog/rust` — parse `Cargo.lock` (v3/v4 format)
- [ ] PURL: `pkg:cargo/{name}@{version}`
- [ ] Unit tests with fixture lockfiles

### 3.7 Ecosystem-aware matching wiring
- [ ] Extend matcher to use OSV ecosystem qualifiers for npm/pypi/maven/
      golang/cargo (already supported by OSV schema)
- [ ] Version comparators from §2.3 wired per ecosystem
- [ ] Integration tests: one real image per ecosystem with known advisories

### Phase 3 exit criteria
- [ ] Scanning a Node.js image catalogs npm deps and matches OSV advisories
- [ ] Scanning a Python image catalogs site-packages and matches OSV
- [ ] Scanning a JVM image catalogs JARs and matches OSV/Maven advisories
- [ ] Scanning a Go-binary image catalogs modules from build info
- [ ] Scanning a Rust image catalogs Cargo.lock entries
- [ ] All catalogers have unit tests; `go vet` + `go test` green

---

## Phase 4 — Differentiators: Layer Blame, Secrets, Hardening, Vuln Delta

**Goal:** this is where PatchFlow stops being "another CVE list" and becomes
the product that decides whether an image should ship and how to fix it.

### 4.1 Layer-blame remediation
- [ ] `internal/analysis/layerblame` — for each finding, attribute the
      introducing layer and the `CreatedBy` command
- [ ] Base-image detection: heuristics on layer count + `CreatedBy` patterns
      to label "base image layers" vs "app layers"
- [ ] Fix-path recommender: emit `Recommendation` with ranked options
      (1. upgrade base image, 2. rebuild with apt/apk upgrade, 3. replace
      with distroless/wolfi, 4. pin patched package version)
- [ ] Surface in `explain` and `scan --format json` output
- [ ] Unit tests with synthetic multi-layer images

### 4.2 Secret scanning (evidence-safe)
- [ ] `internal/analysis/secrets` — scan image config ENV, Docker history
      commands, filesystem files (`.env`, private keys, cloud tokens,
      package manager tokens)
- [ ] Rule set: AWS/GCP/Azure keys, GitHub tokens, private key headers,
      generic high-entropy strings
- [ ] **Redaction mandatory**: store only redacted evidence + SHA-256 hash,
      never raw secret material (`AWS_SECRET_ACCESS_KEY=AKIA****`)
- [ ] `SecretFinding` struct with `RuleID`, `FilePath`, `LayerDigest`,
      `StartLine/EndLine`, `RedactedText`, `Entropy`, `Confidence`
- [ ] Unit tests: each rule matches its pattern; redaction verified

### 4.3 Image hardening rules
- [ ] `internal/analysis/hardening` — detect: runs as root, no USER
      instruction, sensitive ENV, exposed SSH port, package manager cache
      left behind, shells in production image, curl/wget/nc present, sudo
      installed, setuid binaries, world-writable paths, dangerous
      capabilities, missing healthcheck, large unexpected binaries
- [ ] Rule IDs `PF-IMG-*` with severity + actionable recommendation
- [ ] Reads image config (User, Env, Cmd, Healthcheck, etc.) + filesystem
- [ ] Unit tests per rule with crafted image configs

### 4.4 Full image-diff with vuln delta
- [ ] Extend `diff` command: compute vulnerability delta in addition to
      package/layer delta
- [ ] Output: "New vulnerabilities introduced by this build" with layer
      attribution and fix path — the killer CI/CD output from the design doc
- [ ] `--fail-on new-critical` / `--fail-on new-high` flags for gating
- [ ] Integration test: diff two image digests with known vuln delta

### 4.5 Misconfiguration scanning (image config)
- [ ] `internal/analysis/misconfig` — convert image config to Dockerfile-like
      input and run config checks (inspired by Trivy's approach but
      PatchFlow-native rules)
- [ ] Initial rules: no label, missing `org.opencontainers.image.*` metadata,
      `:latest` tag in FROM, broad `EXPOSE`

### Phase 4 exit criteria
- [ ] `scan` output includes layer-blame fix recommendations for findings
- [ ] `scan` detects secrets with redacted evidence and never leaks raw values
- [ ] `scan` emits hardening findings with actionable recommendations
- [ ] `diff old new` shows new vulnerabilities introduced, with layer blame
- [ ] CI gating via `--fail-on` works end-to-end
- [ ] All analyzers have unit tests; `go vet` + `go test` green

---

## Phase 5 — Service, Workers, CI/CD, Kubernetes

**Goal:** turn the CLI engine into a platform: async scanning service,
CI/CD integrations, SARIF, and Kubernetes workload-to-image mapping.

### 5.1 REST API service
- [ ] `cmd/pf-image-scanner-api` — HTTP server exposing:
      `POST /v1/image-scans`, `GET /v1/image-scans/{id}`,
      `GET /v1/image-scans/{id}/findings`, `GET /v1/image-scans/{id}/sbom`,
      `GET /v1/images/{digest}/findings`, `POST /v1/vulndb/sync`
- [ ] Request schema per design doc §13 (organization_id, project_id,
      image_ref, platform, mode, policy_id)
- [ ] Response schema with `summary` + `decision` (allow/warn/block)
- [ ] Auth: API key + (later) OIDC; rate limiting; request size limits
- [ ] OpenAPI spec generated from handlers
- [ ] Integration tests with a test server

### 5.2 Async worker execution model
- [ ] `cmd/pf-image-worker` — consumes scan jobs from a queue
- [ ] Queue: Redis (production) or embedded in-process (dev) behind an
      interface so the CLI can reuse the engine synchronously
- [ ] Content-addressable caching: image digest, layer digest, package
      catalog, vuln DB, SBOM, finding cache keyed by
      `(org, project, digest, platform, scanner_version, vuln_db_version,
        cataloger_version, policy_version)` — skip rescan on cache hit
- [ ] Result normalizer → policy evaluator → dashboard/PR/CI result
- [ ] Worker metrics: scan duration, cache hit rate, queue depth

### 5.3 Policy engine
- [ ] `internal/policy/evaluator` — `PolicyEvaluator` interface
      (interface declared in Phase 1; implement now)
- [ ] Policy document: YAML with severity thresholds, package allowlists,
      layer-blame rules (e.g. "block critical in app layers, warn in base"),
      exception baselines
- [ ] `internal/policy/exceptions` — suppress findings by
      `(vuln_id, package, distro)` with expiry + reason
- [ ] `internal/policy/baseline` — compare against a known-good baseline
- [ ] Decisions: `allow`, `warn`, `block` with human-readable reason
- [ ] Unit tests: each decision path

### 5.4 SARIF output
- [ ] `internal/output/sarif` — project findings to SARIF 2.1.0 for
      GitHub Code Scanning integration
- [ ] `scan --format sarif -o results.sarif`
- [ ] Rule metadata: `PF-IMG-*` hardening rules, CVE rules with advisory URLs
- [ ] Validate output against SARIF schema

### 5.5 CI/CD integrations
- [ ] GitHub Action: `action.yml` wrapping `scan` + `diff` with PR comments
- [ ] GitLab CI template: `.gitlab-ci.yml` include for image scanning
- [ ] PR comment format: summary table + new-findings detail with fix paths
- [ ] `--fail-on` exit codes mapped to CI failure semantics

### 5.6 Kubernetes workload-to-image mapping
- [ ] `internal/integration/k8s` — map running workloads to image digests
      via the Kubernetes API
- [ ] Correlate scan results with runtime exposure: "this vulnerable image
      is actually running in prod namespace X"
- [ ] `scan k8s://namespace/workload` resolver form (later)

### Phase 5 exit criteria
- [ ] API service accepts scan requests and returns normalized results
- [ ] Worker processes scans asynchronously with caching
- [ ] Policy engine produces allow/warn/block decisions from a YAML policy
- [ ] SARIF output validates against the 2.1.0 schema
- [ ] GitHub Action posts a PR comment with scan results
- [ ] K8s mapping identifies which workloads run a vulnerable image
- [ ] `go vet` + `go test` green; API has integration tests

---

## Cross-cutting work (applies to all phases)

- [ ] **Caching layer**: `internal/cache` — digest-keyed caches under
      `.patchflow/cache/` for layers, SBOMs, findings; used by Phase 2
      matcher, Phase 5 worker
- [ ] **Telemetry**: opt-in, anonymous usage stats (scan count, image count,
      finding counts) — never secrets or image content
- [ ] **Docs**: update `QUICKSTART.md` and `README.md` per phase; add
      `docs/` pages for `vulndb`, `policy`, `api`
- [ ] **Benchmarks**: extend `patchflow-benchmarks` with image-scan suites
      comparing PatchFlow vs Trivy on precision, recall, layer attribution
- [ ] **Release**: tag per phase; goreleaser produces cross-platform binaries
      + container images to `ghcr.io/patchflow/image-scanner`

---

## Dependency additions planned

| Phase | Dependency | Purpose | Notes |
|-------|-----------|---------|-------|
| 2 | `modernc.org/sqlite` | Embedded advisory DB | pure-Go, CGo-free |
| 2 | (stdlib `net/http`) | NVD/OSV API clients | no new dep |
| 4 | (stdlib `crypto/sha256`) | Secret hashing | no new dep |
| 5 | `redis/go-redis` or similar | Worker queue | evaluate when Phase 5 starts |
| 5 | (stdlib `net/http`) | REST API server | no new dep |

All new dependencies must be ≥7 days old at adoption and pinned to a specific
version (no `latest` / unbounded ranges).

---

## How to use this file

1. Before starting a phase, read its exit criteria — that is the definition
   of done.
2. Mark items `[~]` when you start them, `[x]` when verified.
3. Do not batch completions — mark `[x]` immediately after verification.
4. If a task is descoped or replaced, strike it through (`~~text~~`) with a
   one-line reason rather than deleting it.
5. At phase completion, add a dated "Phase N shipped" note above the next
   phase's header.

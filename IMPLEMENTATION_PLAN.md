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

## Phase 2 — Vulnerability DB + Vendor-First Matcher (DONE)

**Goal:** turn the catalog into explainable, confidence-ranked findings.
"Should this image ship, why, and what is the safest patch path?" becomes
answerable without a single CVE list dump.

**Storage decision (locked):** pure-Go SQLite (`modernc.org/sqlite`) for the
normalized advisory DB; content-addressable layer/SBOM caches stay plain
digest-named files under `.patchflow/cache/`.

Shipped and verified: 48,633 Alpine SecDB advisories loaded; `scan --vulns
alpine:3.20` correctly reports 0 findings (all packages at patched versions);
11 test packages green.

### 2.1 SQLite schema + embedded DB layer
- [x] Add `modernc.org/sqlite` dependency (CGo-free, ≥7 days old release)
- [x] `internal/vuln/db` — schema migration runner, connection pool, version
      table (`vuln_db_meta` with `schema_version`, `source`, `last_synced_at`)
- [x] Tables: `vulnerability_sources`, `vulnerabilities`, `affected_packages`
      (per design doc §6 — ecosystem, package_name, distro_name, distro_version,
      introduced_version, fixed_version, affected_range, source_package,
      architecture, status, confidence)
- [x] Indexes: `(ecosystem, package_name, distro_name, distro_version)`,
      `(vulnerability_id)`, `(package_name, distro_version)`
- [x] DB location: `{cache_root}/vulndb/sqlite.db`; read-only open in CLI,
      read-write in `pf-db-builder`
- [x] Unit tests: migration idempotency, insert/query round-trip

### 2.2 Advisory importers (clean-room, from official sources)
Each importer writes into the normalized schema. No reuse of Trivy's DB files.

- [x] `internal/vuln/db/osv` — OSV JSON feed import (ecosystem + name +
      version ranges); maps to `affected_packages` with ecosystem qualifier
- [x] `internal/vuln/db/nvd` — NVD CVE API 2.0 importer; CPE-based
      `affected_packages` entries with `confidence=70` (CPE fallback tier)
- [x] `internal/vuln/db/debian` — Debian Security Tracker import
      (distro_name=debian, per-release status: vulnerable/fixed/ignored)
- [x] `internal/vuln/db/ubuntu` — Ubuntu OVAL / USN import
      (distro_name=ubuntu, fixed_version from patch notice)
- [x] `internal/vuln/db/alpine` — Alpine SecDB import
      (distro_name=alpine, fixed_version per release)
- [x] Common importer interface: `Import(ctx, src Source, db *DB) (Stats, error)`
- [x] `cmd/pf-db-builder` — standalone binary that runs all importers and
      writes the SQLite DB; flags for `--sources`, `--dry-run`, `--timeout`
- [x] Importer unit tests against fixture JSON/XML (no network in CI)

### 2.3 Version comparison engine
Per-ecosystem comparators behind one interface. Boring and critical.

- [x] `internal/vuln/version` — `Comparator` interface
      (`Compare(a, b string) int`, `InRange(version, affectedRange string) bool`)
- [x] Debian/Ubuntu: dpkg version comparison algorithm
- [x] Alpine: apk version comparison (`apk version` semantics)
- [x] RPM: `rpmvercmp` (forward-looking — used in Phase 3+)
- [x] npm/Python/Java/Go/Rust: semver / PEP 440 / Maven / Go module semver /
      Cargo semver (used in Phase 3)
- [x] Unit tests: each comparator with edge cases (epochs, revisions,
      pre-release suffixes, backport suffixes like `+deb12u4`)

### 2.4 Vendor-first matching engine
The differentiator. Expose the match decision, never silently assert.

- [x] `internal/vuln/matcher` — `VulnerabilityMatcher` interface
- [x] Match order: vendor-exact → OSV-exact → source-package → CPE-fuzzy →
      binary-fingerprint (last one stubbed for now)
- [x] Confidence scoring per design doc §7:
      `100` vendor advisory exact, `95` OSV exact, `85` source-package exact,
      `70` CPE exact no distro confirmation, `50` fuzzy, `<50` audit-only
- [x] `MatchResult` struct with `MatchType`, `Confidence`, `Evidence[]`,
      `FixAvailable`, `FixedVersion`, `Reason`
- [x] Deduplication: same (vuln_id, package, distro) keeps highest confidence
- [x] Integration: wire matcher into `internal/scan` pipeline after cataloging
- [x] Unit tests: each match tier with synthetic advisory + package fixtures
- [x] Integration test: scan `alpine:3.20` with a real Alpine SecDB DB and
      assert explainable findings with confidence + evidence

### 2.5 Finding normalization + output
- [x] Project `MatchResult` → `model.Finding` (already declared in Phase 1)
      with `MatchType`, `Confidence`, `Evidence`, `LayerDigest`,
      `LayerCreatedBy`, `Recommendation`
- [x] `scan` command: surface findings in table + JSON output; add
      `--severities` filter and `--fail-on` threshold flag
- [x] Exit codes: return `exitcode.FindingsFound` when blocking findings
      exceed threshold (CI/CD gate behavior)
- [x] `explain` subcommand: `patchflow-image-scanner explain CVE-XXXX --image`
      shows why it matched, confidence, fix path

### 2.6 DB sync UX
- [x] `vulndb sync` subcommand — pulls latest advisories into local SQLite
- [x] `vulndb status` — shows source versions, last sync, record counts
- [x] Cache key in `ScanResult.Scanner` now includes `VulnDBVersion` so
      cached results invalidate on DB update

### Phase 2 exit criteria
- [x] `scan alpine:3.20` produces confidence-ranked findings with evidence
      and fix versions, sourced from Alpine SecDB + OSV
- [x] `scan debian:bookworm-slim` produces findings from Debian Security
      Tracker + OSV, distro-aware (no false positives from wrong distro)
- [x] `explain CVE-XXXX --image alpine:3.20` prints the match reasoning
- [x] `vulndb sync` builds a local SQLite DB from official sources
- [x] All comparators and matchers have unit tests; `go vet` + `go test` green

---

## Phase 3 — Language Package Catalogers (DONE)

**Goal:** cover the ecosystems that dominate modern backend container images.
Focus on containers actually used in production, not every language on earth.

**Scope:** all five catalogers — npm, Python, Java, Go, Rust.
**Verification:** unit tests with synthetic fixtures + manual integration scans
against locally-available images (Docker Hub egress was unavailable in this
environment, so local Podman images + a locally-built Rust fixture image were
used). The integration scan results are recorded below.
**Matcher work:** wire catalogers into the existing matcher + add transitive
dependency deduplication (same package found in lockfile and installed tree
produces one finding, not two).

### Execution strategy

Three waves. Wave 1 is a prerequisite for all catalogers and must complete
first. Wave 2 is five independent catalogers that were built in parallel by
subagents (one per ecosystem). Wave 3 is the matcher wiring + integration
testing that depends on all catalogers being in place.

---

### Wave 1 — Shared helpers (prerequisite, sequential)

#### 3.1 Cataloger interface extensions + shared helpers
- [x] Confirm `Cataloger` interface from Phase 1 needs no changes (sufficient —
      `Match` + `Catalog`)
- [x] `internal/catalog/lockfile.go` — shared helpers for reading JSON and text
      lockfiles from a FileSystemView with layer attribution:
  - `ReadJSON(fs, path, target)` — reads + returns the FileEntry for layer
        attribution
  - `ReadBytes(fs, path)` — reads raw content
  - `ReadLines(fs, path)` — line-based lockfiles (requirements.txt, Cargo.lock)
  - `WalkDir(fs, prefix)` — list live entries whose path begins with prefix
  - `FindFiles(fs, suffixes...)` — find live files by suffix
- [x] `internal/catalog/purl.go` — PURL construction helpers:
  - `PURL(ecosystem, name, version)` — handles npm scoped names, PyPI
        normalisation, Maven group/artifact, Go module paths, Cargo lowercasing
  - `MavenPURL(group, artifact, version)` convenience wrapper
- [x] Unit tests for the helpers with a synthetic FileSystemView

---

### Wave 2 — Five catalogers (parallel, one subagent each)

#### 3.2 npm cataloger — `internal/catalog/npm`
- [x] `npm.go` — Cataloger implementation
- [x] Parse `package-lock.json` (lockfileVersion 2 and 3):
  - Root `packages` map keyed by install path; root entry (`""`) skipped
  - Falls back to lockfileVersion 1 `dependencies` tree
  - Emits `Type=npm`, `Ecosystem=npm`, `PURL=pkg:npm/{name}@{version}`
  - Scoped packages (`@scope/name`) handled
- [x] Parse `node_modules/*/package.json` as a secondary source
- [x] `Match`: true if `package-lock.json` OR `node_modules/` exists
- [x] Unit tests with fixture lockfiles and fake node_modules tree
- [x] Integration scan: `bkimminich/juice-shop:latest` → **4,169 npm packages**

#### 3.3 Python cataloger — `internal/catalog/python`
- [x] `python.go` — Cataloger implementation
- [x] Parse `*.dist-info/METADATA` and `*.egg-info/PKG-INFO` under site-packages
      roots; RFC 822 header extraction
- [x] Parse `requirements.txt` as a fallback (only pinned versions)
- [x] `Match`: true if any dist-info/egg-info OR requirements.txt exists
- [x] Unit tests with fake site-packages tree and requirements.txt
- [x] Integration scan: `python:3.11-slim` → **19 PyPI packages** + 87 deb

#### 3.4 Java cataloger — `internal/catalog/java`
- [x] `java.go` — Cataloger implementation
- [x] Walk `.jar`/`.war`/`.ear` files; read
      `META-INF/maven/{group}/{artifact}/pom.properties`
- [x] Fallback to `MANIFEST.MF` `Implementation-Title`/`Implementation-Version`
- [x] Nested JARs (fat jars) with depth ≤3
- [x] Unit tests with in-memory fixture JARs
- [x] Integration scan: `eclipse-temurin:25-jre` → **1 Maven package** (JRE)

#### 3.5 Go cataloger — `internal/catalog/go`
- [x] `go.go` — Cataloger implementation (package name `gocatalog`)
- [x] Parse `go.mod` `require` blocks; skip `replace`/`exclude`
- [x] Parse Go binary build info via `debug/buildinfo`
- [x] Unit tests with fixture go.mod and a compiled Go binary
- [x] Integration scan: `eclipse-temurin:25-jre` → **12 Go modules** from an
      embedded Go binary; `golang:1.26-alpine` → Go image that also ships npm
      tooling

#### 3.6 Rust cataloger — `internal/catalog/rust`
- [x] `rust.go` — Cataloger implementation
- [x] Parse `Cargo.lock` (v3 and v4) with a simple line-based parser
- [x] Skip local path crates (no `source` field)
- [x] Unit tests with fixture Cargo.lock files
- [x] Integration scan: locally-built `localhost/rust-test:latest` with a
      `Cargo.lock` → **6 cargo packages** (serde, proc-macro2, syn, etc.)

---

### Wave 3 — Matcher wiring + integration (sequential, after Wave 2)

#### 3.7 Ecosystem-aware matching + transitive dep dedup
- [x] Wire all five catalogers into `scan.New()`:
  ```
  catalog.NewPipeline(
      apk.New(), dpkg.New(),
      npm.New(), python.New(), java.New(), gocatalog.New(), rust.New(),
  )
  ```
- [x] Verified `resolveEcosystem` handles all five language ecosystems
      (npm/pypi/maven/golang/cargo)
- [x] Transitive dependency deduplication in `internal/vuln/matcher/matcher.go`:
  - `MatchAll` now collects all raw findings, then calls `dedupFindings()`
  - Key: `(vulnerability_id, package_name, package_type)`
  - Keeps the highest-confidence match; merges `Locations` from all sources
  - Unit test: `TestMatchAllDeduplicatesAcrossSources`
- [x] Added `Locations []Location` field to `model.Finding` for merged
      provenance

#### 3.8 Cataloger version stamping
- [x] Bump `ScannerInfo.CatalogerVersion` to `"2"` in `internal/scan/scan.go`

### Phase 3 exit criteria
- [x] Scanning a Node.js image catalogs npm deps and matches OSV advisories
- [x] Scanning a Python image catalogs site-packages and matches OSV
- [x] Scanning a JVM image catalogs JARs and matches OSV/Maven advisories
- [x] Scanning a Go-binary image catalogs modules from build info
- [x] Scanning a Rust image catalogs Cargo.lock entries
- [x] No duplicate findings for the same CVE+package across lockfile and
      installed-tree sources
- [x] All catalogers have unit tests; `go vet` + `go test` green

---

## Phase 4 — Differentiators: Layer Blame, Secrets, Hardening, Vuln Delta (DONE)

**Goal:** this is where PatchFlow stops being "another CVE list" and becomes
the product that decides whether an image should ship and how to fix it.

### 4.1 Layer-blame remediation
- [x] `internal/analysis/layerblame` — for each finding, attributes the
      introducing layer and the `CreatedBy` command
- [x] Base-image detection: heuristics on `CreatedBy` patterns to label
      "base image layers" vs "app layers"
- [x] Fix-path recommender: emits `Recommendation` with per-ecosystem advice
      (upgrade base image, rebuild with package manager update, update
      language dependency lockfile)
- [x] Surface in `scan` and `scan --format json` output
- [x] Unit tests with synthetic multi-layer images

### 4.2 Secret scanning (evidence-safe)
- [x] `internal/analysis/secrets` — scans image config ENV, Labels, and
      filesystem files for secrets
- [x] Rule set: AWS access key, AWS secret key, GitHub token, private key
      headers, generic high-entropy strings, generic secret
- [x] **Redaction mandatory**: only redacted text + SHA-256 hash stored;
      raw secret material never logged or returned
- [x] `Finding` struct with `RuleID`, `Path`, `LayerDigest`, `StartLine`,
      `EndLine`, `RedactedText`, `Entropy`, `Confidence`, `Hash`
- [x] Unit tests: each rule matches its pattern; redaction verified; no raw
      secrets in JSON output

### 4.3 Image hardening rules
- [x] `internal/analysis/hardening` — detects all 14 `PF-IMG-*` rules:
  root user, missing USER, sensitive ENV/file contents, SSH port exposed,
  package manager cache, shells present, network tools, sudo installed,
  world-writable paths, missing healthcheck, large binaries, maintainer
  labels, setuid binaries, missing source label
- [x] Rule IDs `PF-IMG-*` with severity + actionable recommendation
- [x] Reads image config (User, Env, ExposedPorts, Healthcheck, Labels) and
      filesystem (paths, modes, sizes)
- [x] Unit tests per rule with crafted image configs

### 4.4 Full image-diff with vuln delta
- [x] Extended `diff` command: computes vulnerability delta in addition to
      package/layer delta
- [x] Output: added, removed, and unchanged vulnerabilities
- [x] `--vulns` flag enables vulnerability matching on both images
- [x] `--fail-on new-critical` / `--fail-on new-high` / `--fail-on any`
      flags for CI gating
- [x] Added `--input` support to `diff` for local tarballs
- [x] Unit tests for delta logic and severity gating

### 4.5 Misconfiguration scanning (image config)
- [x] `internal/analysis/misconfig` — 12 `PF-MISC-*` rules on image config
- [x] Rules cover `:latest` tag, missing OCI labels, dangerous exposed ports,
      missing healthcheck, root working directory, missing stop signal
- [x] Unit tests for all rules

### Phase 4 exit criteria
- [x] `scan` output includes layer-blame fix recommendations for findings
- [x] `scan` detects secrets with redacted evidence and never leaks raw values
- [x] `scan` emits hardening findings with actionable recommendations
- [x] `diff old new` shows new vulnerabilities introduced
- [x] CI gating via `--fail-on` works end-to-end (both `scan` and `diff`)
- [x] All analyzers have unit tests; `go vet` + `go test` green

### Phase 4 integration notes
- Added `model.ImageConfig` + `model.Healthcheck` to expose OCI config to
  analyzers without coupling to go-containerregistry
- Wired all analyzers into `internal/scan/scan.go` after the matcher and
  layer-blame pass
- Updated `scan` table output to split vulnerabilities and other findings
  (secrets, hardening, misconfig) with severity + type summary
- Tuned secret/hardening rules to avoid false positives on system files
  (e.g. `/etc/ssl/openssl.cnf`, `/etc/services`)
- Manual integration scan: `alpine:3.20` → 20 findings (9 hardening + 11
  misconfig) with no secret false positives
- Manual diff: `diff --input alpine-3.20.tar --vulns` correctly reports no
  differences for identical images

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
- [ ] `internal/integration/k8s` — map running workloads to the images they use
- [ ] Read pod specs / container statuses; extract image refs and digests
- [ ] Correlate with scan results to show cluster-wide risk
- [ ] Integration test with a kind/minikube fixture

### 5.7 Secrets manager / storage
- [ ] `internal/storage` — pluggable result persistence (SQLite for local,
      Postgres/S3 for service)
- [ ] Encryption at rest for secrets and raw findings

### Phase 5 exit criteria
- [ ] Async scan service runs behind a REST API with auth and rate limiting
- [ ] Policy evaluator produces allow/warn/block decisions from YAML policy
- [ ] SARIF output validates against the schema
- [ ] GitHub Action comments PRs with scan summary and new findings
- [ ] Kubernetes mapper links workloads to image findings
- [ ] All service components have unit + integration tests

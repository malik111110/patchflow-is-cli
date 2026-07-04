# PatchFlow Image Scanner — Quickstart

`patchflow-image-scanner` is a native Go, OCI-first, digest-first, layer-aware
container image scanner. It resolves an image, reconstructs its layered
filesystem, detects the OS, catalogs OS **and language** packages with layer
attribution, matches them against a local vulnerability database, and emits
confidence-ranked findings plus a CycloneDX 1.6 SBOM.

Beyond package cataloging and CVE matching, the scanner also performs:

- **Layer-blame remediation** — attributes each finding to the `RUN`/`COPY`
  layer that introduced it and recommends a fix path.
- **Secret scanning** — scans image config (ENV, Labels) and filesystem files
  for AWS keys, GitHub tokens, private keys, and high-entropy strings.
  Raw secrets are never logged; only redacted text + SHA-256 hash are returned.
- **Image hardening checks** — 14 `PF-IMG-*` rules (root user, missing USER,
  SSH exposed, sudo installed, world-writable paths, missing healthcheck, etc.).
- **Misconfiguration scanning** — 12 `PF-MISC-*` rules on image config
  (`:latest` tag, missing OCI labels, dangerous exposed ports, etc.).
- **Vulnerability delta analysis** — `diff` compares two image versions and
  reports newly introduced CVEs, packages added/removed/upgraded, and layer
  changes.

This guide gets you from zero to a working scan in under five minutes.

---

## 1. Install

### Option A — Build from source (recommended for development)

Requires Go 1.25+ and `make`.

```bash
cd /Users/digitalcenter/patchflow-is-cli
make build          # produces ./patchflow-image-scanner
./patchflow-image-scanner version
```

The `make build` target bakes `Version`, `Commit`, and `Date` into the binary
via `-ldflags`, so `version` reports accurate provenance.

### Option B — Run the distroless container image (no install)

Built with Podman; works with Docker too. The image is `nonroot`,
`distroless`, and CGo-free.

```bash
podman run --rm patchflow/image-scanner:latest version
```

To scan an image from the host, mount the Podman/Docker socket and the
credential helper paths you need (see §4 below).

### Option C — Pre-built release binary

Download a tarball from the releases page for your platform
(`linux_amd64`, `linux_arm64`, `macos_x86_64`, `macos_arm64`,
`windows_amd64`, `windows_arm64`), extract it, and put
`patchflow-image-scanner` on your `PATH`.

---

## 2. Your first scan

Scan a public image from a registry. The default output is a human-readable
table summarizing the image, OS, layers, and a sample of packages.

```bash
./patchflow-image-scanner scan alpine:3.20
```

Expected output (abridged):

```
Image:    index.docker.io/library/alpine:3.20
Digest:   sha256:abcd...
OS:       alpine 3.20
Layers:   1
Packages: 14

By ecosystem:
  os/alpine           14

Packages (showing 14 of 14):
  alpine-baselayout   3.6.5.0-r1    alpine
  alpine-keys         2.4-r1        alpine
  ...
```

### Show layer provenance

Add `--show-layers` to see each layer's digest, creation time, and the
`created_by` command (the `RUN`/`COPY` that introduced it). This is the basis
for layer attribution on every package.

```bash
./patchflow-image-scanner scan alpine:3.20 --show-layers
```

---

## 3. Supported image sources

The scanner accepts five input forms. Pass a registry reference as a positional
arg, or use `--input` for local archives/layouts.

| Source        | Syntax                                          | Notes                                              |
|---------------|-------------------------------------------------|----------------------------------------------------|
| Registry tag  | `ghcr.io/org/api:1.2.3`                         | Default registry is Docker Hub (`alpine:3.20`).    |
| Registry digest | `ghcr.io/org/api@sha256:...`                  | Digest is the canonical, content-addressed identity. |
| Tarball       | `--input image.tar`                             | `docker save` / `podman save` / OCI archive.       |
| OCI layout    | `--input ./oci-image/`                          | A directory containing an `oci-layout` + `index.json`. |
| Docker daemon | `docker-daemon:myapp:latest`                    | Reads from the local Docker daemon API.            |
| Podman daemon | `podman:myapp:latest`                           | Uses the Podman Docker-compatible socket.          |

> **Tag is advisory, digest is identity.** When you pass a tag, the scanner
> resolves and reports the canonical manifest digest. Always pin by digest in
> CI/CD for reproducible scans.

Examples:

```bash
# Pull by digest (reproducible)
./patchflow-image-scanner scan ghcr.io/org/api@sha256:abc123... --format json

# Scan a saved tarball offline
docker save myapp:latest -o myapp.tar
./patchflow-image-scanner scan --input myapp.tar --format cyclonedx -o sbom.json

# Scan from the local Podman daemon
./patchflow-image-scanner scan podman:myapp:latest

# Select a platform from a multi-arch manifest
./patchflow-image-scanner scan alpine:3.20 --platform linux/arm64
```

---

## 4. Authentication for private registries

The scanner uses [`google/go-containerregistry`](https://github.com/google/go-containerregistry)
under the hood, so it honors the standard Docker credential chain:

1. `~/.docker/config.json` (created by `docker login` / `podman login`)
2. Credential helpers (`docker-credential-ecr-login`, `docker-credential-osxkeychain`, …)
3. Environment variables for headless CI:
   - `DOCKER_USERNAME` + `DOCKER_PASSWORD` — basic auth for any registry
   - `GITHUB_TOKEN` — recommended for `ghcr.io`
   - Cloud-specific helpers (e.g. `AWS_PROFILE` for ECR)

Example for GHCR in CI:

```bash
echo "$GITHUB_TOKEN" | docker login ghcr.io -u "$GITHUB_USER" --password-stdin
./patchflow-image-scanner scan ghcr.io/org/api:1.2.3 --format json -o scan.json
```

When running the distroless container, mount the host's Docker config so the
scanner can read cached credentials:

```bash
podman run --rm \
  -v "$HOME/.docker:/nonroot/.docker:ro" \
  -e DOCKER_CONFIG=/nonroot/.docker \
  patchflow/image-scanner:latest scan ghcr.io/org/api:1.2.3
```

For Podman daemon scans inside the container, also mount the Podman socket:

```bash
podman run --rm \
  -v "$XDG_RUNTIME_DIR/podman/podman.sock:/podman.sock:Z" \
  -e DOCKER_HOST=unix:///podman.sock \
  patchflow/image-scanner:latest scan podman:myapp:latest
```

---

## 5. Output formats

Every subcommand accepts `-f/--format` and `-o/--output`.

| Command  | `-f` values                  | Default    |
|----------|------------------------------|------------|
| `scan`   | `table`, `json`, `cyclonedx` | `table`    |
| `sbom`   | `cyclonedx`, `patchflow`     | `cyclonedx`|
| `diff`   | `table`, `json`              | `table`    |
| `explain`| `table`, `json` (`--json`)   | `table`    |

The global `--json` flag forces JSON output for any subcommand regardless of
`-f`, which is convenient in CI scripts.

### Generate a CycloneDX 1.6 SBOM

```bash
./patchflow-image-scanner sbom debian:bookworm-slim -o sbom.cdx.json
```

The `sbom` command is purpose-built for SBOM emission and defaults to
CycloneDX. Use `-f patchflow` for the PatchFlow-native envelope, which
includes layer provenance and scan metadata on top of the package list.

### Machine-readable scan result

```bash
./patchflow-image-scanner scan alpine:3.20 --format json -o scan.json
# or equivalently:
./patchflow-image-scanner scan alpine:3.20 --json -o scan.json
```

---

## 6. Compare two image versions (`diff`)

`diff` is the CI/CD delta command: it scans two images and reports only what
changed — packages added, removed, or upgraded, plus layers introduced or
removed. Each added/upgraded package carries the layer digest that introduced
it, so you can point at the exact `RUN`/`COPY` to fix.

```bash
./patchflow-image-scanner diff alpine:3.19 alpine:3.20
```

Output (abridged):

```
Old: index.docker.io/library/alpine:3.19 (sha256:aaa...)
New: index.docker.io/library/alpine:3.20 (sha256:bbb...)

Upgraded packages (3):
  ~ alpine-baselayout   3.6.4.0-r1 -> 3.6.5.0-r1  (alpine)
    layer: sha256:ccc...
  ...

Layers added (1):
  + sha256:ddd...
    ADD file:abc...
```

For CI gating, emit JSON and parse it with `jq`:

```bash
./patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb --format json -o delta.json
jq '.added | length' delta.json     # number of new packages
jq '.upgraded | length' delta.json  # number of version bumps
```

---

## 7. Vulnerability scanning (`--vulns`)

The scanner ships with a local SQLite vulnerability database built from
official advisory feeds: OSV, Alpine SecDB, Debian Security Tracker, Ubuntu
OVAL, and NVD. Matching is vendor-first — it prefers distro-specific advisories
over generic CVE feeds and assigns a confidence score to every finding.

### Build the vulnerability database

Before using `--vulns`, build the local DB with the `pf-db-builder` binary:

```bash
# Build all sources (OSV, Alpine, Debian, Ubuntu, NVD)
go run ./cmd/pf-db-builder --verbose

# Build only specific sources
go run ./cmd/pf-db-builder --sources osv,alpine-secdb --verbose

# Dry run (parse feeds, don't write to DB)
go run ./cmd/pf-db-builder --dry-run

# Use a custom DB path
go run ./cmd/pf-db-builder --db /path/to/vulndb.db
```

The DB is stored at `~/.config/patchflow-image-scanner/vulndb/sqlite.db`
(or `$PATCHFLOW_VULNDB_PATH` if set). Set `NVD_API_KEY` to increase the NVD
rate limit from 5 to 50 requests per 30 seconds.

### Scan with vulnerabilities

```bash
# Scan and match vulnerabilities
./patchflow-image-scanner scan alpine:3.20 --vulns

# Filter to critical and high only
./patchflow-image-scanner scan alpine:3.20 --vulns --severities critical,high

# CI gating: fail if any high or critical findings
./patchflow-image-scanner scan ghcr.io/org/api:1.2.3 --vulns --fail-on high

# JSON output for programmatic consumption
./patchflow-image-scanner scan alpine:3.20 --vulns --format json -o scan.json
```

### Check vuln DB status

```bash
./patchflow-image-scanner vulndb status
```

Output shows each advisory source with record counts, last sync time, and DB
version.

### Confidence scoring

Every vulnerability finding carries a confidence score based on the match tier:

| Score | Match type                | Example                              |
|-------|---------------------------|--------------------------------------|
| 100   | Vendor advisory exact     | Alpine SecDB says package X is fixed in Y |
| 95    | OSV exact                 | OSV entry matches package + version  |
| 85    | Source-package exact      | Distro source package name match     |
| 70    | CPE exact (no distro)     | NVD CPE match without distro confirmation |
| 50    | Fuzzy                     | Name similarity match                |
| <50   | Audit-only                | Low-confidence, informational        |

### Supported ecosystems

The matcher handles both OS packages and language packages:

| Ecosystem | Cataloger source                          |
|-----------|-------------------------------------------|
| Alpine    | `/lib/apk/db/installed`                   |
| Debian/Ubuntu | `/var/lib/dpkg/status`               |
| npm       | `package-lock.json` (v2/v3) + `node_modules/*/package.json` |
| PyPI      | `*.dist-info/METADATA` + `requirements.txt` |
| Maven     | JAR/WAR `META-INF/maven/.../pom.properties` |
| Go        | `go.mod` + Go binary build info           |
| Cargo     | `Cargo.lock` (v3/v4)                      |

---

## 8. Explain a vulnerability (`explain`)

`explain` shows why a vulnerability matched an image — the advisory tier,
confidence score, evidence, installed vs fixed version, and fix-path
recommendation.

```bash
# Explain a CVE in the context of an image
./patchflow-image-scanner explain CVE-2023-42363 --image alpine:3.20

# Explain without an image (advisory lookup only)
./patchflow-image-scanner explain CVE-2024-12345

# Explain against a local tarball
./patchflow-image-scanner explain CVE-2023-42363 --input alpine.tar

# JSON output
./patchflow-image-scanner explain CVE-2023-42363 --image alpine:3.20 --json
```

---

## 9. Layer-blame remediation

Every finding includes layer attribution: which layer introduced the vulnerable
package, the `RUN`/`COPY` command that created it, and a fix-path
recommendation.

```bash
./patchflow-image-scanner scan alpine:3.20 --vulns --show-layers
```

Output includes:

```
Findings (3):
  [HIGH] CVE-2023-42363  libexpat 2.5.0 → 2.5.0-r1  (alpine)
    Layer:    sha256:abc123...
    Created:  ADD file:...
    Fix path: Rebuild with `apk upgrade` or pin libexpat>=2.5.0-r1
```

The scanner also distinguishes **base image layers** from **app layers** using
heuristics on `CreatedBy` patterns, so you can tell whether a vulnerability
comes from the base image or your own Dockerfile.

---

## 10. Secret scanning

The scanner detects secrets in image config (ENV, Labels) and filesystem files.
Raw secret material is **never** logged or returned — only redacted text and a
SHA-256 hash are included in the output.

Detected secret types:

| Rule          | Pattern                                    |
|---------------|--------------------------------------------|
| AWS access key | `AKIA[0-9A-Z]{16}`                        |
| AWS secret key | 40-char high-entropy string near AWS key  |
| GitHub token  | `gh[ps]_[A-Za-z0-9]{36}`                  |
| Private key   | `-----BEGIN (RSA\|EC\|OPENSSH) PRIVATE KEY-----` |
| High entropy  | Shannon entropy > 4.5 in long strings     |
| Generic secret | Common secret variable names + values     |

Secrets are included in `scan` output automatically — no flag needed.

---

## 11. Image hardening and misconfiguration checks

The scanner evaluates the image config and filesystem against 26 rules:

**Hardening (`PF-IMG-*`, 14 rules):**
- Root user or missing USER directive
- Sensitive ENV/file contents
- SSH port exposed
- Package manager cache present
- Shells present in final image
- Network tools installed (curl, wget, nc)
- sudo installed
- World-writable paths
- Missing healthcheck
- Large binaries (>100MB)
- setuid/setgid binaries
- Missing source label

**Misconfiguration (`PF-MISC-*`, 12 rules):**
- `:latest` tag used
- Missing OCI labels (source, revision, version)
- Dangerous exposed ports (22, 2375, 5601)
- Missing healthcheck
- Root working directory
- Missing stop signal

These findings appear in `scan` output alongside vulnerability findings,
separated by type in the table view.

---

## 12. Vulnerability delta with `diff --vulns`

The `diff` command can compute the vulnerability delta between two image
versions — newly introduced CVEs, resolved CVEs, and unchanged CVEs.

```bash
# Compare two image versions with vuln delta
./patchflow-image-scanner diff alpine:3.19 alpine:3.20 --vulns

# CI gating: fail if new critical or high vulns introduced
./patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb \
  --vulns --fail-on new-high

# JSON output for programmatic consumption
./patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb \
  --vulns --format json -o delta.json
```

The `--fail-on` values for `diff` are prefixed with `new-` to distinguish
newly introduced findings from pre-existing ones:
`new-critical|new-high|new-medium|new-low|any`.

---

## 13. Structured exit codes

The scanner exits with structured codes so CI/CD can distinguish failure modes
rather than treating every non-zero exit as identical.

| Code | Meaning                       | CI action                       |
|------|-------------------------------|---------------------------------|
| `0`  | Scan completed, no blocking findings | Proceed                  |
| `1`  | Blocking findings found       | Fail the build                  |
| `2`  | Configuration error           | Fail (fix the invocation)       |
| `3`  | Internal scanner error        | Alert / file a bug              |
| `4`  | Network or registry error     | Retry with backoff              |
| `5`  | Authentication error          | Fail (fix credentials)          |
| `6`  | Timeout exceeded              | Retry with a larger `--timeout` |

Example CI snippet that retries network errors but fails fast on auth:

```bash
./patchflow-image-scanner scan ghcr.io/org/api:$SHA --format json -o scan.json
code=$?
case $code in
  0)   echo "scan ok" ;;
  4|6) echo "transient error ($code), retrying" ; exit 2 ;;  # let CI retry
  5)   echo "auth error, check credentials" ; exit 1 ;;
  *)   echo "scan failed with code $code" ; exit 1 ;;
esac
```

---

## 14. Common flags

| Flag                | Scope      | Description                                            |
|---------------------|------------|--------------------------------------------------------|
| `--json`            | global     | Force JSON output for any subcommand.                  |
| `-q, --quiet`       | global     | Suppress non-essential output (scan time, package sample). |
| `-v, --verbose`     | global     | Enable development-level logging.                      |
| `--no-color`        | global     | Disable ANSI color output (auto-detected in CI).       |
| `-f, --format`      | subcommand | Output format (see §5).                                |
| `-o, --output`      | subcommand | Write to a file instead of stdout.                     |
| `--input`           | `scan`, `sbom`, `diff` | Local tarball or OCI layout path.                  |
| `--platform`        | `scan`, `sbom`, `diff`, `explain` | Select platform for multi-arch manifests (e.g. `linux/arm64`). |
| `--timeout`         | `scan`, `sbom`, `diff` | Scan timeout (default `10m` for scan/sbom, `15m` for diff). |
| `--show-layers`     | `scan`     | List layer provenance in the table output.             |
| `--vulns`           | `scan`, `diff` | Run vulnerability matching after cataloging (requires local vuln DB). |
| `--fail-on`         | `scan`, `diff` | Exit non-zero if findings at/above severity. `scan`: `critical\|high\|medium\|low\|any`. `diff`: `new-critical\|new-high\|new-medium\|new-low\|any`. |
| `--severities`      | `scan`     | Filter findings to comma-separated severities (e.g. `critical,high`). |

---

## 15. A 60-second CI/CD recipe

Drop this into a CI step to scan every pushed image, match vulnerabilities,
emit a CycloneDX SBOM, and gate on the exit code.

```bash
set -euo pipefail

IMAGE="ghcr.io/org/api:${GIT_SHA}"
DIGEST="$(./patchflow-image-scanner scan "$IMAGE" --format json \
            | jq -r '.image.digest')"

# Scan with vulns + hardening + secrets; fail on critical or high
./patchflow-image-scanner scan "$IMAGE@${DIGEST}" --vulns --fail-on high \
  --format json -o scan.json

# Generate a CycloneDX SBOM pinned by digest
./patchflow-image-scanner sbom "$IMAGE@${DIGEST}" -f cyclonedx -o sbom.cdx.json

# Delta vs the previously-scanned image (stored as prev-digest.txt)
if [[ -f prev-digest.txt ]]; then
  PREV="$(cat prev-digest.txt)"
  ./patchflow-image-scanner diff "$IMAGE@${PREV}" "$IMAGE@${DIGEST}" \
    --vulns --fail-on new-high --format json -o delta.json
fi
echo "$DIGEST" > prev-digest.txt
```

Upload `sbom.cdx.json`, `scan.json`, and `delta.json` as CI artifacts for
auditability and downstream policy evaluation.

---

## 16. Verify the install

```bash
./patchflow-image-scanner version
./patchflow-image-scanner --help
./patchflow-image-scanner scan --help
./patchflow-image-scanner scan alpine:3.20
```

If `version` reports `commit: dev` and `built: unknown`, you ran `go build`
without the ldflags — use `make build` to embed provenance.

---

## Where to go next

- **`CLI.md`** — full command and flag reference for every subcommand.
- **`scan --help`**, **`sbom --help`**, **`diff --help`**, **`explain --help`** — inline flag reference.
- **`internal/scan/scan.go`** — the pipeline orchestration.
- **`internal/image/resolver/`** — reference parsing and source dispatch.
- **`internal/exitcode/`** — the full structured exit-code table.
- **`IMPLEMENTATION_PLAN.md`** — phase-by-phase build history and roadmap.

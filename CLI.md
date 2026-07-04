# PatchFlow Image Scanner — CLI Reference

Complete command and flag reference for `patchflow-image-scanner` and
`pf-db-builder`. For a quick introduction, see [`QUICKSTART.md`](QUICKSTART.md).

---

## Command tree

```
patchflow-image-scanner
├── version                          Print build version and exit
├── scan [IMAGE]                     Scan a container image
├── sbom [IMAGE]                     Generate an SBOM from an image
├── diff [OLD] [NEW]                 Compare two images
├── explain CVE-YYYY-NNNNN           Explain a vulnerability
└── vulndb                           Manage the local vulnerability database
    └── status                       Show advisory source status

pf-db-builder                        Build the vulnerability database
```

---

## Global flags

Available on all subcommands:

| Flag           | Type | Default | Description                                      |
|----------------|------|---------|--------------------------------------------------|
| `--json`       | bool | `false` | Force machine-readable JSON output.              |
| `-q, --quiet`  | bool | `false` | Suppress non-essential output.                   |
| `-v, --verbose`| bool | `false` | Enable development-level logging.                |
| `--no-color`   | bool | `false` | Disable ANSI color output (auto-detected in CI). |
| `-h, --help`   | bool | `false` | Show help for the command.                       |

---

## `scan` — Scan a container image

Resolves the image, reconstructs the layered filesystem, detects the OS,
catalogs OS and language packages with layer attribution, optionally matches
vulnerabilities, and runs secret/hardening/misconfig analysis.

### Usage

```
patchflow-image-scanner scan [IMAGE] [flags]
```

### Flags

| Flag             | Type     | Default | Description |
|------------------|----------|---------|-------------|
| `-f, --format`   | string   | `table` | Output format: `table`, `json`, `cyclonedx` |
| `-o, --output`   | string   | `""`    | Write report to file (stdout if omitted) |
| `--input`        | string   | `""`    | Local tarball or OCI layout path (instead of a registry ref) |
| `--platform`     | string   | `""`    | Platform for multi-arch manifests (e.g. `linux/arm64`) |
| `--timeout`      | duration | `10m`   | Scan timeout |
| `--show-layers`  | bool     | `false` | List layer provenance in the output |
| `--vulns`        | bool     | `false` | Run vulnerability matching after cataloging (requires local vuln DB) |
| `--fail-on`      | string   | `""`    | Exit non-zero if findings at or above this severity: `critical\|high\|medium\|low\|any` |
| `--severities`   | string   | `""`    | Filter findings to these severities (comma-separated, e.g. `critical,high`) |

### Examples

```bash
# Basic scan
patchflow-image-scanner scan alpine:3.20

# Scan with vulnerability matching, JSON output
patchflow-image-scanner scan alpine:3.20 --vulns --format json -o scan.json

# CI gating: fail on high or critical findings
patchflow-image-scanner scan ghcr.io/org/api:1.2.3 --vulns --fail-on high

# Scan a local tarball
patchflow-image-scanner scan --input image.tar --format cyclonedx -o sbom.json

# Scan from Docker daemon
patchflow-image-scanner scan docker-daemon:myapp:latest

# Scan from Podman daemon with platform selection
patchflow-image-scanner scan podman:myapp:latest --platform linux/arm64

# Filter to critical and high only
patchflow-image-scanner scan alpine:3.20 --vulns --severities critical,high

# Show layer provenance
patchflow-image-scanner scan alpine:3.20 --show-layers
```

### What `scan` does

1. **Resolve** the image reference (registry, digest, tarball, OCI layout, Docker/Podman daemon)
2. **Extract** layers in order, applying whiteout + opaque-whiteout, symlink resolution
3. **Detect OS** (Alpine, Debian, Ubuntu, etc.)
4. **Catalog packages** — OS packages (apk, dpkg) and language packages (npm, PyPI, Maven, Go, Cargo)
5. **Match vulnerabilities** (if `--vulns`) — vendor-first matching with confidence scoring
6. **Layer-blame** — attribute each finding to the introducing layer + `CreatedBy` command
7. **Secret scanning** — scan image config and filesystem for secrets (redacted output)
8. **Hardening checks** — 14 `PF-IMG-*` rules on image config and filesystem
9. **Misconfig checks** — 12 `PF-MISC-*` rules on image config
10. **Output** in the requested format

---

## `sbom` — Generate an SBOM

Generate a Software Bill of Materials from a container image. Default output is
CycloneDX 1.6 JSON. Use `--format patchflow` for the PatchFlow-native JSON
envelope (includes layer provenance and scan metadata).

### Usage

```
patchflow-image-scanner sbom [IMAGE] [flags]
```

### Flags

| Flag             | Type     | Default      | Description |
|------------------|----------|--------------|-------------|
| `-f, --format`   | string   | `cyclonedx`  | SBOM format: `cyclonedx`, `patchflow` |
| `-o, --output`   | string   | `""`         | Write SBOM to file (stdout if omitted) |
| `--input`        | string   | `""`         | Local tarball or OCI layout path |
| `--platform`     | string   | `""`         | Platform for multi-arch manifests |
| `--timeout`      | duration | `10m`        | Scan timeout |

### Examples

```bash
# CycloneDX 1.6 SBOM (default)
patchflow-image-scanner sbom debian:bookworm-slim -o sbom.cdx.json

# PatchFlow-native JSON envelope (includes layer provenance)
patchflow-image-scanner sbom alpine:3.20 --format patchflow -o sbom.pf.json

# SBOM from a local tarball
patchflow-image-scanner sbom --input image.tar --format cyclonedx -o sbom.json
```

---

## `diff` — Compare two images

Compare two container images and report the delta: packages added, removed, or
upgraded, layers introduced or removed, and (with `--vulns`) newly introduced
or resolved vulnerabilities.

### Usage

```
patchflow-image-scanner diff [OLD] [NEW] [flags]
```

### Flags

| Flag             | Type     | Default  | Description |
|------------------|----------|----------|-------------|
| `-f, --format`   | string   | `table`  | Output format: `table`, `json` |
| `-o, --output`   | string   | `""`     | Write diff to file (stdout if omitted) |
| `--input`        | string   | `""`     | Local tarball or OCI layout path to diff against itself |
| `--platform`     | string   | `""`     | Platform for multi-arch manifests |
| `--timeout`      | duration | `15m`    | Scan timeout (applies to both images) |
| `--vulns`        | bool     | `false`  | Run vulnerability matching on both images and report new findings |
| `--fail-on`      | string   | `""`     | Exit non-zero if new findings at or above: `new-critical\|new-high\|new-medium\|new-low\|any` |

### Examples

```bash
# Basic package + layer delta
patchflow-image-scanner diff alpine:3.19 alpine:3.20

# Full delta including vulnerability changes
patchflow-image-scanner diff alpine:3.19 alpine:3.20 --vulns

# CI gating: fail if new high or critical vulns introduced
patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb \
  --vulns --fail-on new-high

# JSON output for programmatic consumption
patchflow-image-scanner diff old@sha256:aaa new@sha256:bbb \
  --vulns --format json -o delta.json

# Diff a local tarball against itself (for testing)
patchflow-image-scanner diff --input image.tar --input image.tar --vulns
```

### Diff output fields (JSON)

```json
{
  "old": { "reference": "...", "digest": "sha256:..." },
  "new": { "reference": "...", "digest": "sha256:..." },
  "packages": {
    "added": [...],
    "removed": [...],
    "upgraded": [
      {
        "name": "alpine-baselayout",
        "old_version": "3.6.4.0-r1",
        "new_version": "3.6.5.0-r1",
        "ecosystem": "alpine",
        "layer_digest": "sha256:..."
      }
    ]
  },
  "layers": {
    "added": [...],
    "removed": [...]
  },
  "vulnerabilities": {
    "added": [...],
    "removed": [...],
    "unchanged": [...]
  }
}
```

---

## `explain` — Explain a vulnerability

Explain a specific vulnerability in the context of an image. Shows the match
reasoning (advisory tier, confidence score, evidence), installed vs fixed
version, and fix-path recommendation.

### Usage

```
patchflow-image-scanner explain CVE-YYYY-NNNNN [flags]
```

### Flags

| Flag         | Type   | Default | Description |
|--------------|--------|---------|-------------|
| `--image`    | string | `""`    | Image reference to check the vuln against |
| `--input`    | string | `""`    | Local tarball or OCI layout path |
| `--platform` | string | `""`    | Platform for multi-arch images |

### Examples

```bash
# Explain a CVE in the context of an image
patchflow-image-scanner explain CVE-2023-42363 --image alpine:3.20

# Advisory lookup only (no image scan)
patchflow-image-scanner explain CVE-2024-12345

# Explain against a local tarball
patchflow-image-scanner explain CVE-2023-42363 --input alpine.tar

# JSON output
patchflow-image-scanner explain CVE-2023-42363 --image alpine:3.20 --json
```

### Output

```
CVE-2023-42363
  Title:    libexpat heap use-after-free
  Severity: HIGH
  Source:   alpine-secdb (confidence: 100)

  Affected packages in alpine:3.20:
    expat 2.5.0 → fixed in 2.5.0-r1
      Match: vendor-exact (Alpine SecDB)
      Layer: sha256:abc123...
      Created by: ADD file:...

  Recommendation:
    Rebuild with `apk upgrade` or pin expat>=2.5.0-r1 in the Dockerfile.
```

---

## `vulndb` — Manage the vulnerability database

Manage the embedded SQLite vulnerability database. The scanner uses a local
database built from upstream advisory feeds.

### Subcommand: `vulndb status`

Show the status of each advisory source in the local DB.

```bash
patchflow-image-scanner vulndb status
```

Output:

```
Vulnerability Database
  Path:    ~/.config/patchflow-image-scanner/vulndb/sqlite.db
  Version: 2

  Sources:
    osv                    48,633 records    synced 2026-07-04
    alpine-secdb           12,401 records    synced 2026-07-04
    debian-security-tracker 8,234 records    synced 2026-07-04
    ubuntu-oval             6,892 records    synced 2026-07-04
    nvd                    78,421 records    synced 2026-07-04
```

---

## `pf-db-builder` — Build the vulnerability database

Standalone binary that runs all configured advisory importers against their
upstream feeds and writes results into a local SQLite database.

### Usage

```
pf-db-builder [flags]
```

### Flags

| Flag         | Type     | Default | Description |
|--------------|----------|---------|-------------|
| `--db`       | string   | `""`    | Path to SQLite database (default: `$PATCHFLOW_VULNDB_PATH` or `~/.config/patchflow-image-scanner/vulndb/sqlite.db`) |
| `--sources`  | string   | `""`    | Comma-separated sources to run (default: all). Valid: `osv`, `alpine-secdb`, `debian-security-tracker`, `ubuntu-oval`, `nvd` |
| `--dry-run`  | bool     | `false` | Parse feeds but do not write to DB |
| `--verbose`  | bool     | `false` | Print verbose progress |
| `--timeout`  | duration | `4h`    | Maximum total run time |

### Environment variables

| Variable       | Description |
|----------------|-------------|
| `NVD_API_KEY`  | NVD API key (optional; increases rate limit from 5 to 50 req/30s) |
| `PATCHFLOW_VULNDB_PATH` | Override the default DB path |

### Examples

```bash
# Build all sources
go run ./cmd/pf-db-builder --verbose

# Build only OSV and Alpine SecDB
go run ./cmd/pf-db-builder --sources osv,alpine-secdb --verbose

# Dry run (parse but don't write)
go run ./cmd/pf-db-builder --dry-run

# Custom DB path
go run ./cmd/pf-db-builder --db /opt/patchflow/vulndb.db

# With NVD API key for faster NVD imports
NVD_API_KEY=your-key go run ./cmd/pf-db-builder --verbose
```

### Advisory sources

| Source                   | Feed format | Coverage |
|--------------------------|-------------|----------|
| `osv`                    | OSV JSON    | Broad language + OS ecosystems |
| `alpine-secdb`           | Alpine SecDB | Alpine-specific CVE feed |
| `debian-security-tracker`| JSON        | Debian per-release status |
| `ubuntu-oval`            | bzip2 XML   | Ubuntu per-release OVAL |
| `nvd`                    | NVD API v2  | CVSS / CPE enrichment (slowest) |

Importers run sequentially in the order: OSV → Alpine → Debian → Ubuntu → NVD.

---

## Image input sources

The scanner accepts five input forms:

| Source          | Syntax                       | Notes |
|-----------------|------------------------------|-------|
| Registry tag    | `ghcr.io/org/api:1.2.3`      | Default registry is Docker Hub (`alpine:3.20`) |
| Registry digest | `ghcr.io/org/api@sha256:...` | Canonical, content-addressed identity |
| Tarball         | `--input image.tar`          | `docker save` / `podman save` / OCI archive |
| OCI layout      | `--input ./oci-image/`       | Directory with `oci-layout` + `index.json` |
| Docker daemon   | `docker-daemon:myapp:latest` | Reads from local Docker daemon API |
| Podman daemon   | `podman:myapp:latest`        | Uses Podman Docker-compatible socket |

> **Tag is advisory, digest is identity.** When you pass a tag, the scanner
> resolves and reports the canonical manifest digest. Always pin by digest in
> CI/CD for reproducible scans.

---

## Authentication for private registries

The scanner uses [`google/go-containerregistry`](https://github.com/google/go-containerregistry)
and honors the standard Docker credential chain:

1. `~/.docker/config.json` (created by `docker login` / `podman login`)
2. Credential helpers (`docker-credential-ecr-login`, `docker-credential-osxkeychain`, ...)
3. Environment variables:
   - `DOCKER_USERNAME` + `DOCKER_PASSWORD` — basic auth for any registry
   - `GITHUB_TOKEN` — recommended for `ghcr.io`

```bash
# GHCR in CI
echo "$GITHUB_TOKEN" | docker login ghcr.io -u "$GITHUB_USER" --password-stdin
patchflow-image-scanner scan ghcr.io/org/api:1.2.3 --format json -o scan.json
```

---

## Exit codes

| Code | Meaning                       | CI action                       |
|------|-------------------------------|---------------------------------|
| `0`  | Scan completed, no blocking findings | Proceed                  |
| `1`  | Blocking findings found       | Fail the build                  |
| `2`  | Configuration error           | Fail (fix the invocation)       |
| `3`  | Internal scanner error        | Alert / file a bug              |
| `4`  | Network or registry error     | Retry with backoff              |
| `5`  | Authentication error          | Fail (fix credentials)          |
| `6`  | Timeout exceeded              | Retry with a larger `--timeout` |

---

## Confidence scoring

Every vulnerability finding carries a confidence score:

| Score | Match type                | Example |
|-------|---------------------------|---------|
| 100   | Vendor advisory exact     | Alpine SecDB says package X is fixed in Y |
| 95    | OSV exact                 | OSV entry matches package + version |
| 85    | Source-package exact      | Distro source package name match |
| 70    | CPE exact (no distro)     | NVD CPE match without distro confirmation |
| 50    | Fuzzy                     | Name similarity match |
| <50   | Audit-only                | Low-confidence, informational |

---

## Supported package ecosystems

| Ecosystem | Cataloger source                          | Vuln matching |
|-----------|-------------------------------------------|---------------|
| Alpine    | `/lib/apk/db/installed`                   | Alpine SecDB + OSV |
| Debian    | `/var/lib/dpkg/status`                    | Debian Security Tracker + OSV |
| Ubuntu    | `/var/lib/dpkg/status`                    | Ubuntu OVAL + OSV |
| npm       | `package-lock.json` (v2/v3) + `node_modules/*/package.json` | OSV |
| PyPI      | `*.dist-info/METADATA` + `requirements.txt` | OSV |
| Maven     | JAR/WAR `META-INF/maven/.../pom.properties` | OSV |
| Go        | `go.mod` + Go binary build info           | OSV |
| Cargo     | `Cargo.lock` (v3/v4)                      | OSV |

---

## Analysis findings

Beyond vulnerability matching, the scanner produces findings from three
analysis passes:

### Secret scanning (evidence-safe)

| Rule            | Pattern |
|-----------------|---------|
| AWS access key  | `AKIA[0-9A-Z]{16}` |
| AWS secret key  | 40-char high-entropy string near AWS key |
| GitHub token    | `gh[ps]_[A-Za-z0-9]{36}` |
| Private key     | `-----BEGIN (RSA\|EC\|OPENSSH) PRIVATE KEY-----` |
| High entropy    | Shannon entropy > 4.5 |
| Generic secret  | Common secret variable names + values |

Raw secrets are never logged. Output contains only redacted text + SHA-256 hash.

### Image hardening (`PF-IMG-*`, 14 rules)

Root user, missing USER, sensitive ENV, SSH exposed, package cache, shells,
network tools, sudo, world-writable paths, missing healthcheck, large binaries,
maintainer labels, setuid binaries, missing source label.

### Misconfiguration (`PF-MISC-*`, 12 rules)

`:latest` tag, missing OCI labels, dangerous exposed ports (22, 2375, 5601),
missing healthcheck, root working directory, missing stop signal, and more.

---

## Build and install

### From source

```bash
cd /path/to/patchflow-is-cli
make build          # produces ./patchflow-image-scanner
./patchflow-image-scanner version
```

The `make build` target bakes `Version`, `Commit`, and `Date` into the binary
via `-ldflags`.

### Distroless container

```bash
podman run --rm patchflow/image-scanner:latest version
```

### Pre-built release binary

Download a tarball from the releases page for your platform
(`linux_amd64`, `linux_arm64`, `macos_x86_64`, `macos_arm64`,
`windows_amd64`, `windows_arm64`), extract it, and put
`patchflow-image-scanner` on your `PATH`.

### Build the vuln DB builder

```bash
go build -o pf-db-builder ./cmd/pf-db-builder
```

---

## See also

- [`QUICKSTART.md`](QUICKSTART.md) — 5-minute quickstart guide
- [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) — phase-by-phase build history and roadmap
- `internal/scan/scan.go` — pipeline orchestration
- `internal/image/resolver/` — reference parsing and source dispatch
- `internal/exitcode/` — structured exit-code definitions

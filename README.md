# CRA-Switch GitHub Action (`theperipetycompany/cra-switch-action@v1`)

Zero-dependency **EU CRA Article 14** lockfile scanner, **CycloneDX 1.6 / SPDX 2.3 SBOM** uploader, **OpenVEX v0.2.0** publisher, and **ENISA SRP 24-hour early warning** readiness check against **CISA KEV** & **ENISA EUVD** — **free for unlimited public repositories** on GitHub Actions Marketplace.

- **Local Zero-Auth CLI First:** Test locally on call #1 with zero login or API keys:
  ```bash
  npx -y @craswitch/cli scan --json
  ```
- **Mode A — Lockfile Attestation (default):** Discovers repository lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`, `requirements.txt`, `poetry.lock`, `pom.xml`), generates a CycloneDX 1.6 SBOM + OpenVEX v0.2.0 document, evaluates production dependencies against **CISA KEV** / **ENISA EUVD** + **`.cra-vex.json`** v2 suppressions & `triageEvents`, and writes a GitHub Step Summary.
- **Mode B — CI SBOM Upload (Chain Syft / Trivy SBOMs):** Consumes any pre-built **CycloneDX 1.6** or **SPDX 2.3** JSON SBOM (`sbom-path` from `anchore/sbom-action` / Syft, `aquasecurity/trivy-action` / Trivy, Cargo Auditable, etc.), evaluates against KEV/EUVD, and optionally uploads to `POST /api/v1/sbom` (`https://craswitch.dev`).

> **4-State Triage Guardrail:** Raw lockfile or SBOM matches ALWAYS enter `triage_required` (4-hour internal Triage SLA, OpenVEX `under_investigation`) and **NEVER** start the statutory 24-hour **ENISA SRP** Article 14 clock until a vendor explicitly confirms exploitation (`confirmed_exploited`) in `.cra-vex.json` `triageEvents` or via the confirmation webhook.

---

## Mode A: Lockfile Attestation Workflow (Free Unlimited Public Repos)

```yaml
name: EU CRA Article 14 Compliance Check

on:
  push:
    branches: [main]
  pull_request:
  release:
    types: [published]

jobs:
  cra-switch:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run CRA-Switch Lockfile Attestation (Mode A)
        id: cra
        uses: theperipetycompany/cra-switch-action@v1
        with:
          fail-on-confirmed: 'true'
          out-dir: '.cra-switch'
          # Optional: connect to hosted CRA-Switch
          # cra-switch-url: 'https://craswitch.dev'
          # webhook-secret: ${{ secrets.CRA_SWITCH_WEBHOOK_SECRET }}

      - name: Upload CycloneDX SBOM & OpenVEX Artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cra-switch-artifacts
          path: |
            ${{ steps.cra.outputs.sbom-path }}
            ${{ steps.cra.outputs.vex-path }}
```

---

## Mode B: Chain Pre-Built SBOMs (Syft & Trivy Recipes)

Already generating a CycloneDX or SPDX SBOM in CI? Pipe it straight into `theperipetycompany/cra-switch-action@v1` for **CISA KEV / ENISA EUVD** matching, **`.cra-vex.json`** triage, and **OpenVEX** output.

### Recipe 1: Chain `anchore/sbom-action` (Syft) → `cra-switch-action@v1`

```yaml
name: EU CRA Article 14 SBOM Check (Syft + CRA-Switch)

on:
  push:
    branches: [main]
  release:
    types: [published]

jobs:
  sbom-cra-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Generate CycloneDX 1.6 SBOM with Syft
        uses: anchore/sbom-action@v0
        with:
          path: .
          format: cyclonedx-json
          output-file: sbom.cdx.json

      - name: Run EU CRA Article 14 KEV/EUVD & OpenVEX Triage (Mode B)
        id: cra-sbom
        uses: theperipetycompany/cra-switch-action@v1
        with:
          sbom-path: 'sbom.cdx.json'
          fail-on-confirmed: 'true'
          out-dir: '.cra-switch'
          # Optional hosted upload (Scale / Organization tiers):
          # cra-switch-url: 'https://craswitch.dev'
          # sbom-api-token: ${{ secrets.CRA_SWITCH_SBOM_API_TOKEN }}
```

### Recipe 2: Chain `aquasecurity/trivy-action` (Trivy) → `cra-switch-action@v1`

```yaml
name: EU CRA Article 14 SBOM Check (Trivy + CRA-Switch)

on:
  push:
    branches: [main]
  release:
    types: [published]

jobs:
  trivy-cra-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Generate CycloneDX SBOM with Trivy
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: 'fs'
          scan-ref: '.'
          format: 'cyclonedx'
          output: 'trivy-sbom.cdx.json'

      - name: Run EU CRA Article 14 KEV/EUVD & OpenVEX Triage (Mode B)
        id: cra-sbom
        uses: theperipetycompany/cra-switch-action@v1
        with:
          sbom-path: 'trivy-sbom.cdx.json'
          fail-on-confirmed: 'true'
          out-dir: '.cra-switch'
          # Optional hosted upload (Scale / Organization tiers):
          # cra-switch-url: 'https://craswitch.dev'
          # sbom-api-token: ${{ secrets.CRA_SWITCH_SBOM_API_TOKEN }}
```

---

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `lockfile-paths` | `""` (auto-discover) | Mode A: Comma- or newline-separated lockfile paths relative to workspace root. |
| `sbom-path` | `""` | Mode B: Path to a pre-built CycloneDX 1.6 or SPDX 2.3 JSON SBOM file. |
| `sbom-api-token` | `""` | Mode B: Bearer token for authenticating `POST /api/v1/sbom`. |
| `cra-switch-url` | `""` | CRA-Switch API base URL (`https://craswitch.dev`). Required for Mode B remote upload. |
| `webhook-secret` | `""` | Optional HMAC-SHA256 shared secret for signing OCI/SBOM submissions. |
| `fail-on-kev` | `""` (`true` unless `fail-on-confirmed` is `true`) | Exit non-zero if any unsuppressed KEV (`triage_required` or `confirmed_exploited`) is detected. |
| `fail-on-confirmed` | `'false'` | Exit non-zero ONLY when `confirmed_exploited` vulnerabilities exist (does not fail on unconfirmed `triage_required` matches). |
| `out-dir` | `'.cra-switch'` | Output directory for `sbom.cdx.json` and `vex.openvex.json`. |

## Outputs

| Output | Description |
| --- | --- |
| `component-count` | Total components in the SBOM. |
| `kev-count` | Total unsuppressed KEV matches (`triage_required` + `confirmed_exploited`). |
| `triage-required-count` | Raw matches awaiting vendor triage (`triage_required`, 4h internal SLA). |
| `confirmed-exploited-count` | Vendor-confirmed actively exploited vulnerabilities (`confirmed_exploited`, 24h statutory clock). |
| `triage-state` | Canonical 4-state status: `clean`, `not_affected`, `triage_required`, or `confirmed_exploited`. |
| `status` | Backward-compatible status output. |
| `mode` | `lockfile_attestation` (Mode A) or `ci_sbom_upload` (Mode B). |
| `sbom-path` | Path to SBOM JSON file. |
| `vex-path` | Path to generated OpenVEX v0.2.0 JSON document. |

## `.cra-vex.json` v2 Configuration Example

Scaffold interactively-free with `npx -y @craswitch/cli init-vex --json`:

```json
{
  "version": "2",
  "securityContactEmail": "security@example.eu",
  "coordinatorCsirt": "BSI (DE)",
  "euMemberStatesDistributed": ["DE", "FR", "NL"],
  "suppressions": [
    {
      "vulnerabilityId": "CVE-2021-23337",
      "purl": "pkg:npm/lodash@4.17.20",
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impactStatement": "lodash.template() is never invoked by this service.",
      "sourcePath": ".cra-vex.json"
    }
  ],
  "triageEvents": [
    {
      "vulnerabilityId": "CVE-2021-23337",
      "purl": "pkg:npm/lodash@4.17.20",
      "detectedAt": "2026-10-01T08:00:00Z",
      "triagedAt": "2026-10-01T09:15:00Z",
      "determination": "not_affected",
      "triagedBy": "security-eng@example.eu",
      "note": "Verified template() unreachable in production build."
    }
  ]
}
```

## Monorepo Source Reference

Production workflows should pin the GitHub Actions Marketplace release (`uses: theperipetycompany/cra-switch-action@v1`). For bleeding-edge testing directly against the monorepo source tree, you can also reference `uses: theperipetycompany/cra-switch/packages/action@main`.

## Legal Disclaimer

> DRAFT COMPLIANCE AID ONLY — NOT LEGAL ADVICE. CRA-Switch aggregates public vulnerability feeds (CISA KEV, ENISA EUVD, OSV/GHSA) on a best-effort basis and NEVER auto-submits reports to ENISA. Official Article 14 submissions must be filed by the vendor at https://portal.cra-srp.enisa.europa.eu.

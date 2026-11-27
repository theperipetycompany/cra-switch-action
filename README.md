# CRA-Switch GitHub Action (`theperipetycompany/cra-switch-action`)

Zero-dependency GitHub Action supporting **two operating modes** and the **EU CRA Article 14 4-State Triage Machine**:

- **Mode A — Release-Tag Lockfile Attestation (default):** Discovers repository lockfiles, generates a CycloneDX 1.6 SBOM + OpenVEX v0.2.0 document, evaluates production dependencies against CISA KEV / ENISA EUVD feeds + `.cra-vex.json` v2 suppressions & `triageEvents`, and writes a GitHub Step Summary.
- **Mode B — CI SBOM Upload (Scale & Organization tiers):** Accepts a pre-built **CycloneDX 1.6** or **SPDX 2.3** JSON SBOM (`sbom-path` from Syft, Trivy, Cargo Auditable, etc.), uploads it directly to `POST /api/v1/sbom` authenticated with `sbom-api-token`, and reports the 4-state triage posture.

> **4-State Triage Guardrail:** Raw lockfile or SBOM matches ALWAYS enter `triage_required` (4-hour internal Triage SLA) and **NEVER** start the statutory 24-hour ENISA Article 14 clock until a vendor explicitly confirms exploitation (`confirmed_exploited`) in `.cra-vex.json` `triageEvents` or via the confirmation webhook.

## Mode A: Lockfile Attestation Workflow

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

      - name: Setup Node 22
        uses: actions/setup-node@v4
        with:
          node-version: '22'

      - name: Run CRA-Switch Lockfile Attestation (Mode A)
        id: cra
        uses: theperipetycompany/cra-switch/packages/action@main
        # Note: Publishing a standalone mirror (theperipetycompany/cra-switch-action@v1)
        # requires bundling packages/core into the action artifact first.
        with:
          fail-on-kev: 'false'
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

## Mode B: CI SBOM Upload Workflow (CycloneDX 1.6 / SPDX 2.3)

```yaml
      - name: Upload Pre-Built SBOM to CRA-Switch (Mode B)
        id: cra-sbom
        uses: theperipetycompany/cra-switch/packages/action@main
        with:
          sbom-path: 'dist/app.spdx.json'
          cra-switch-url: 'https://craswitch.dev'
          sbom-api-token: ${{ secrets.CRA_SWITCH_SBOM_API_TOKEN }}
          fail-on-kev: 'false'
          fail-on-confirmed: 'true'
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `lockfile-paths` | `""` (auto-discover) | Mode A: Comma- or newline-separated lockfile paths relative to workspace root. |
| `sbom-path` | `""` | Mode B: Path to a pre-built CycloneDX 1.6 or SPDX 2.3 JSON SBOM file. |
| `sbom-api-token` | `""` | Mode B: Bearer token for authenticating `POST /api/v1/sbom`. |
| `cra-switch-url` | `""` | CRA-Switch API base URL (`https://craswitch.dev`). Required for Mode B remote upload. |
| `webhook-secret` | `""` | Optional HMAC-SHA256 shared secret for signing OCI/SBOM submissions. |
| `fail-on-kev` | `'true'` | Exit non-zero if any unsuppressed KEV (`triage_required` or `confirmed_exploited`) is detected. |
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

## Legal Disclaimer

> DRAFT COMPLIANCE AID ONLY — NOT LEGAL ADVICE. CRA-Switch aggregates public vulnerability feeds (CISA KEV, ENISA EUVD, OSV/GHSA) on a best-effort basis and NEVER auto-submits reports to ENISA. Official Article 14 submissions must be filed by the vendor at https://portal.cra-srp.enisa.europa.eu.

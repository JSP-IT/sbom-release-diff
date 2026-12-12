# sbom-release-diff v0.1.1

A security update of sbom-release-diff. Updating is recommended; the command line, the output and `report_version` 1 are unchanged.

## Security

- `serde_json` is updated to 1.0.157, which fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659. The tool parses untrusted SBOM files with it.
- `serde`, `serde_core` and `serde_derive` move from the yanked 1.0.229 to 1.0.230.

## Changed

- Dependabot keeps the Cargo dependencies and GitHub Actions up to date every week.

## Install

Download an archive below and verify it:

```sh
sha256sum --check --ignore-missing checksums.txt
```

Or build from source with Rust 1.85 or later:

```sh
cargo install --locked --git https://github.com/JSP-IT/sbom-release-diff --tag v0.1.1
```

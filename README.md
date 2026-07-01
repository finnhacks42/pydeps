# Python Dependency CVE Report

Resolve the full transitive dependency set for one or more pip requirement files
on Linux, then query OSV for known PyPI vulnerabilities.

## Usage

```bash
python3 pydeps_audit.py \
  --requirement requirements.in \
  --python-version 3.11 \
  --min-severity HIGH \
  --cve-only \
  --output report.md \
  --json report.json
```

The script does not install the resolved packages. It runs `uv pip compile` to
produce pinned requirements in a temporary directory, queries OSV's
`/v1/querybatch` API, hydrates returned advisory IDs through OSV's
`/v1/vulns/{id}` API, and renders a Markdown report. Findings without
machine-readable severity are shown in a separate unranked section.

Use `--cve-only` to include only advisories that have CVE aliases.

## Requirements

- Python 3.10 or newer.
- `uv` on `PATH`.
- Network access to PyPI and OSV for real audits.

By default, the script points `UV_CACHE_DIR` at `.uv-cache` in the current
workspace if `UV_CACHE_DIR` is not already set. This avoids failures in
restricted environments where the home cache directory is read-only.

## Exit Codes

- `0`: no ranked findings met the selected severity threshold.
- `1`: at least one ranked finding met the selected severity threshold.
- `2`: input, resolution, or OSV query failure.

## Tests

```bash
python3 -m unittest -v
```

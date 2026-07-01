#!/usr/bin/env python3
"""Resolve Python dependencies for Linux and report OSV vulnerabilities."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
PINNED_REQUIREMENT_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([^\s;#\\]+)"
)
CVSS_VECTOR_RE = re.compile(r"^CVSS:(?P<version>3\.[01]|4\.0)/")


@dataclasses.dataclass(frozen=True, order=True)
class Package:
    name: str
    version: str


@dataclasses.dataclass(frozen=True)
class Finding:
    package: str
    version: str
    vuln_id: str
    aliases: tuple[str, ...]
    summary: str
    details: str
    severity: str | None
    score: float | None
    fixed_versions: tuple[str, ...]
    references: tuple[str, ...]

    @property
    def cve_ids(self) -> tuple[str, ...]:
        return tuple(alias for alias in self.aliases if alias.startswith("CVE-"))


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    requirements = [Path(path) for path in args.requirement]
    missing = [str(path) for path in requirements if not path.exists()]
    if missing:
        print(f"Requirement file not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    try:
        packages, compiled_text = resolve_dependencies(
            requirements=requirements,
            python_version=args.python_version,
            platform=args.platform,
            uv_cache_dir=Path(args.uv_cache_dir) if args.uv_cache_dir else None,
        )
        osv_results = query_osv(packages, args.osv_url, args.batch_size)
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = parse_osv_results(packages, osv_results)
    if args.cve_only:
        findings = [finding for finding in findings if finding.cve_ids]
    threshold_findings, unranked_findings = filter_findings(findings, args.min_severity)
    generated_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    report = render_markdown_report(
        packages=packages,
        threshold_findings=threshold_findings,
        unranked_findings=unranked_findings,
        input_files=requirements,
        python_version=args.python_version,
        platform=args.platform,
        min_severity=args.min_severity,
        cve_only=args.cve_only,
        generated_at=generated_at,
    )
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        print(report)

    if args.json_output:
        payload = render_json_report(
            packages=packages,
            findings=threshold_findings,
            unranked_findings=unranked_findings,
            input_files=requirements,
            python_version=args.python_version,
            platform=args.platform,
            min_severity=args.min_severity,
            cve_only=args.cve_only,
            generated_at=generated_at,
            compiled_requirements=compiled_text,
        )
        Path(args.json_output).write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    return 1 if threshold_findings else 0


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Resolve a requirements input for Linux with uv, query OSV for PyPI "
            "vulnerabilities, and render a severity-filtered report."
        )
    )
    parser.add_argument(
        "-r",
        "--requirement",
        action="append",
        required=True,
        help="Requirements-style input file. May be provided more than once.",
    )
    parser.add_argument(
        "--python-version",
        required=True,
        help="Python version to resolve for, for example 3.10, 3.11, or 3.12.",
    )
    parser.add_argument(
        "--platform",
        default="linux",
        help="uv --python-platform value. Defaults to linux.",
    )
    parser.add_argument(
        "--min-severity",
        default="HIGH",
        type=lambda value: value.upper(),
        choices=tuple(SEVERITY_ORDER),
        help="Minimum ranked severity to include. Defaults to HIGH.",
    )
    parser.add_argument(
        "--output",
        help="Write Markdown report to this file instead of stdout.",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        help="Write a machine-readable JSON report to this file.",
    )
    parser.add_argument(
        "--cve-only",
        action="store_true",
        help="Only include findings with CVE aliases.",
    )
    parser.add_argument(
        "--osv-url",
        default=OSV_QUERYBATCH_URL,
        help=f"OSV querybatch URL. Defaults to {OSV_QUERYBATCH_URL}.",
    )
    parser.add_argument(
        "--batch-size",
        default=100,
        type=positive_int,
        help="Number of packages per OSV querybatch call. Defaults to 100.",
    )
    parser.add_argument(
        "--uv-cache-dir",
        help=(
            "Directory for uv cache. Defaults to .uv-cache in the current "
            "workspace when UV_CACHE_DIR is not already set."
        ),
    )
    return parser.parse_args(argv)


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


class AuditError(RuntimeError):
    pass


def resolve_dependencies(
    requirements: list[Path],
    python_version: str,
    platform: str,
    uv_cache_dir: Path | None,
) -> tuple[list[Package], str]:
    with tempfile.TemporaryDirectory(prefix="pydeps-audit-") as temp_dir:
        compiled_path = Path(temp_dir) / "requirements.txt"
        cmd = [
            "uv",
            "pip",
            "compile",
            "--python-version",
            python_version,
            "--python-platform",
            platform,
            "--format",
            "requirements.txt",
            "--no-header",
            "--no-annotate",
            "--output-file",
            str(compiled_path),
            *[str(path) for path in requirements],
        ]
        env = os.environ.copy()
        if "UV_CACHE_DIR" not in env:
            cache_dir = uv_cache_dir if uv_cache_dir else Path.cwd() / ".uv-cache"
            cache_dir.mkdir(parents=True, exist_ok=True)
            env["UV_CACHE_DIR"] = str(cache_dir)

        try:
            result = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
        except FileNotFoundError as exc:
            raise AuditError("uv is not installed or is not on PATH") from exc

        if result.returncode != 0:
            stderr = result.stderr.strip()
            stdout = result.stdout.strip()
            message = stderr or stdout or f"uv exited with {result.returncode}"
            raise AuditError(f"uv dependency resolution failed: {message}")

        compiled_text = compiled_path.read_text(encoding="utf-8")
        packages = parse_compiled_requirements(compiled_text)
        if not packages:
            raise AuditError("uv produced no pinned package requirements")
        return packages, compiled_text


def parse_compiled_requirements(text: str) -> list[Package]:
    packages: dict[str, Package] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("--"):
            continue
        if line.startswith(("-r ", "-c ", "-e ", "--hash")):
            continue
        match = PINNED_REQUIREMENT_RE.match(line)
        if not match:
            continue
        name, version = match.groups()
        canonical_name = canonicalize_name(name)
        packages[canonical_name] = Package(name=canonical_name, version=version)
    return sorted(packages.values(), key=lambda package: package.name)


def canonicalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def query_osv(packages: list[Package], osv_url: str, batch_size: int) -> list[dict[str, Any]]:
    all_results: list[dict[str, Any]] = []
    vuln_cache: dict[str, dict[str, Any]] = {}
    for start in range(0, len(packages), batch_size):
        batch = packages[start : start + batch_size]
        payload = {
            "queries": [
                {
                    "package": {"name": package.name, "ecosystem": "PyPI"},
                    "version": package.version,
                }
                for package in batch
            ]
        }
        decoded = fetch_json(osv_url, method="POST", payload=payload)

        results = decoded.get("results")
        if not isinstance(results, list):
            raise AuditError("OSV response did not contain a results list")
        if len(results) != len(batch):
            raise AuditError(
                f"OSV returned {len(results)} results for {len(batch)} package queries"
            )
        all_results.extend(hydrate_osv_results(results, osv_url, vuln_cache))
    return all_results


def fetch_json(
    url: str, method: str = "GET", payload: dict[str, Any] | None = None
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response_body = response.read().decode("utf-8")
    except urllib.error.URLError as exc:
        raise AuditError(f"OSV request failed for {url}: {exc}") from exc

    try:
        decoded = json.loads(response_body)
    except json.JSONDecodeError as exc:
        raise AuditError(f"OSV returned invalid JSON for {url}") from exc
    if not isinstance(decoded, dict):
        raise AuditError(f"OSV returned a non-object JSON response for {url}")
    return decoded


def hydrate_osv_results(
    results: list[dict[str, Any]],
    querybatch_url: str,
    vuln_cache: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    vulns_base_url = querybatch_url.rsplit("/querybatch", 1)[0] + "/vulns"
    hydrated_results: list[dict[str, Any]] = []
    for result in results:
        hydrated_vulns: list[dict[str, Any]] = []
        for vuln in result.get("vulns", []) or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = vuln.get("id")
            if not vuln_id:
                hydrated_vulns.append(vuln)
                continue
            vuln_id = str(vuln_id)
            if vuln_id not in vuln_cache:
                vuln_cache[vuln_id] = fetch_json(f"{vulns_base_url}/{vuln_id}")
            hydrated_vulns.append(vuln_cache[vuln_id])
        hydrated_result = dict(result)
        hydrated_result["vulns"] = hydrated_vulns
        hydrated_results.append(hydrated_result)
    return hydrated_results


def parse_osv_results(
    packages: list[Package], osv_results: list[dict[str, Any]]
) -> list[Finding]:
    findings: list[Finding] = []
    for package, result in zip(packages, osv_results):
        for vuln in result.get("vulns", []) or []:
            severity, score = extract_severity(vuln)
            references = tuple(
                ref.get("url", "")
                for ref in vuln.get("references", [])
                if isinstance(ref, dict) and ref.get("url")
            )
            findings.append(
                Finding(
                    package=package.name,
                    version=package.version,
                    vuln_id=str(vuln.get("id", "")),
                    aliases=tuple(sorted(str(alias) for alias in vuln.get("aliases", []))),
                    summary=str(vuln.get("summary", "")),
                    details=str(vuln.get("details", "")),
                    severity=severity,
                    score=score,
                    fixed_versions=extract_fixed_versions(vuln, package.name),
                    references=references,
                )
            )
    return sorted_findings(findings)


def extract_severity(vuln: dict[str, Any]) -> tuple[str | None, float | None]:
    severities = vuln.get("severity", []) or []
    numeric_scores: list[float] = []
    textual_severities: list[str] = []
    for entry in severities:
        if not isinstance(entry, dict):
            continue
        score_text = str(entry.get("score", "")).strip()
        if not score_text:
            continue
        numeric = score_to_number(score_text)
        if numeric is not None:
            numeric_scores.append(numeric)
            continue
        normalized = normalize_severity_text(score_text)
        if normalized:
            textual_severities.append(normalized)

    if numeric_scores:
        max_score = max(numeric_scores)
        return score_to_severity(max_score), max_score

    database_specific = vuln.get("database_specific")
    if isinstance(database_specific, dict):
        normalized = normalize_severity_text(str(database_specific.get("severity", "")))
        if normalized:
            textual_severities.append(normalized)

    if textual_severities:
        return max(textual_severities, key=lambda value: SEVERITY_ORDER[value]), None

    return None, None


def score_to_number(score_text: str) -> float | None:
    try:
        numeric = float(score_text)
    except ValueError:
        numeric = None
    if numeric is not None and 0 <= numeric <= 10:
        return numeric

    match = CVSS_VECTOR_RE.match(score_text)
    if not match:
        return None
    if match.group("version").startswith("3."):
        return cvss_v3_base_score(score_text)
    return None


def normalize_severity_text(value: str) -> str | None:
    normalized = value.strip().upper()
    if normalized in SEVERITY_ORDER:
        return normalized
    if normalized in {"MODERATE", "IMPORTANT"}:
        return "MEDIUM"
    return None


def score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def cvss_v3_base_score(vector: str) -> float | None:
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        metrics[key] = value

    try:
        scope = metrics["S"]
        iss = 1 - (
            (1 - {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["C"]])
            * (1 - {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["I"]])
            * (1 - {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["A"]])
        )
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        if scope == "U":
            pr = {"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]]
            impact = 6.42 * iss
        else:
            pr = {"N": 0.85, "L": 0.68, "H": 0.5}[metrics["PR"]]
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        exploitability = 8.22 * av * ac * pr * ui
    except KeyError:
        return None

    if impact <= 0:
        return 0.0
    if scope == "U":
        return cvss_round_up(min(impact + exploitability, 10))
    return cvss_round_up(min(1.08 * (impact + exploitability), 10))


def cvss_round_up(value: float) -> float:
    return math.ceil(value * 10) / 10.0


def extract_fixed_versions(vuln: dict[str, Any], package_name: str) -> tuple[str, ...]:
    fixed_versions: set[str] = set()
    for affected in vuln.get("affected", []) or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package")
        if isinstance(package, dict):
            affected_name = package.get("name")
            ecosystem = package.get("ecosystem")
            if ecosystem and ecosystem != "PyPI":
                continue
            if affected_name and canonicalize_name(str(affected_name)) != package_name:
                continue
        for version in affected.get("versions", []) or []:
            # OSV's explicit affected versions are not fixed versions.
            _ = version
        for range_entry in affected.get("ranges", []) or []:
            if not isinstance(range_entry, dict):
                continue
            for event in range_entry.get("events", []) or []:
                if isinstance(event, dict) and event.get("fixed"):
                    fixed_versions.add(str(event["fixed"]))
    return tuple(sorted(fixed_versions, key=version_sort_key))


def version_sort_key(version: str) -> tuple[Any, ...]:
    parts = re.split(r"([0-9]+)", version)
    return tuple(int(part) if part.isdigit() else part.lower() for part in parts)


def filter_findings(
    findings: list[Finding], min_severity: str
) -> tuple[list[Finding], list[Finding]]:
    threshold = SEVERITY_ORDER[min_severity]
    ranked: list[Finding] = []
    unranked: list[Finding] = []
    for finding in findings:
        if finding.severity is None:
            unranked.append(finding)
        elif SEVERITY_ORDER[finding.severity] >= threshold:
            ranked.append(finding)
    return sorted_findings(ranked), sorted_findings(unranked)


def sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (
            finding.package,
            finding.version,
            -(SEVERITY_ORDER.get(finding.severity or "", 0)),
            -(finding.score or 0.0),
            finding.vuln_id,
        ),
    )


def render_markdown_report(
    packages: list[Package],
    threshold_findings: list[Finding],
    unranked_findings: list[Finding],
    input_files: list[Path],
    python_version: str,
    platform: str,
    min_severity: str,
    cve_only: bool,
    generated_at: str,
) -> str:
    lines = [
        "# Python Dependency Vulnerability Report",
        "",
        "## Run Metadata",
        "",
        f"- Generated: `{generated_at}`",
        f"- Python version: `{python_version}`",
        f"- Platform: `{platform}`",
        f"- Minimum severity: `{min_severity}`",
        f"- CVE only: `{str(cve_only).lower()}`",
        f"- Input files: {', '.join(f'`{path}`' for path in input_files)}",
        "",
        "## Resolved Dependencies",
        "",
    ]
    lines.extend(f"- `{package.name}=={package.version}`" for package in packages)
    lines.extend(["", f"## Findings At Or Above `{min_severity}`", ""])

    if threshold_findings:
        append_findings(lines, threshold_findings)
    else:
        lines.append("No ranked findings met the selected severity threshold.")

    lines.extend(["", "## Unranked Findings", ""])
    if unranked_findings:
        append_findings(lines, unranked_findings)
    else:
        lines.append("No findings were missing machine-readable severity.")

    return "\n".join(lines).rstrip() + "\n"


def append_findings(lines: list[str], findings: list[Finding]) -> None:
    current_package: str | None = None
    for finding in findings:
        package_header = f"{finding.package}=={finding.version}"
        if package_header != current_package:
            if current_package is not None:
                lines.append("")
            lines.append(f"### `{package_header}`")
            lines.append("")
            current_package = package_header
        severity = finding.severity or "UNRANKED"
        score = f" ({finding.score:.1f})" if finding.score is not None else ""
        cves = ", ".join(finding.cve_ids) if finding.cve_ids else "None"
        aliases = ", ".join(finding.aliases) if finding.aliases else "None"
        fixes = ", ".join(finding.fixed_versions) if finding.fixed_versions else "None listed"
        summary = finding.summary or first_sentence(finding.details) or "No summary provided"
        lines.extend(
            [
                f"- **{finding.vuln_id}**: {summary}",
                f"  - Severity: `{severity}{score}`",
                f"  - CVEs: {cves}",
                f"  - Aliases: {aliases}",
                f"  - Fixed versions: {fixes}",
            ]
        )
        if finding.references:
            lines.append(f"  - References: {', '.join(finding.references[:5])}")


def first_sentence(value: str) -> str:
    stripped = " ".join(value.split())
    if not stripped:
        return ""
    return stripped.split(". ", 1)[0]


def render_json_report(
    packages: list[Package],
    findings: list[Finding],
    unranked_findings: list[Finding],
    input_files: list[Path],
    python_version: str,
    platform: str,
    min_severity: str,
    cve_only: bool,
    generated_at: str,
    compiled_requirements: str,
) -> dict[str, Any]:
    return {
        "metadata": {
            "generated_at": generated_at,
            "python_version": python_version,
            "platform": platform,
            "min_severity": min_severity,
            "cve_only": cve_only,
            "input_files": [str(path) for path in input_files],
        },
        "dependencies": [dataclasses.asdict(package) for package in packages],
        "findings": [finding_to_json(finding) for finding in findings],
        "unranked_findings": [finding_to_json(finding) for finding in unranked_findings],
        "compiled_requirements": compiled_requirements,
    }


def finding_to_json(finding: Finding) -> dict[str, Any]:
    return {
        "package": finding.package,
        "version": finding.version,
        "id": finding.vuln_id,
        "aliases": list(finding.aliases),
        "cve_ids": list(finding.cve_ids),
        "summary": finding.summary,
        "details": finding.details,
        "severity": finding.severity,
        "score": finding.score,
        "fixed_versions": list(finding.fixed_versions),
        "references": list(finding.references),
    }


if __name__ == "__main__":
    raise SystemExit(main())

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

import pydeps_audit as audit


class ParseRequirementsTests(unittest.TestCase):
    def test_parse_compiled_requirements_ignores_non_pins(self):
        text = """
        # generated comment
        --index-url https://pypi.org/simple
        Flask==2.3.3 ; python_version >= "3.8"
        Werkzeug==2.3.7
            --hash=sha256:abc
        -r other.txt
        not-a-pin>=1
        """

        self.assertEqual(
            audit.parse_compiled_requirements(text),
            [
                audit.Package(name="flask", version="2.3.3"),
                audit.Package(name="werkzeug", version="2.3.7"),
            ],
        )


class SeverityTests(unittest.TestCase):
    def test_numeric_scores_map_to_cvss_bands(self):
        self.assertEqual(audit.score_to_severity(3.9), "LOW")
        self.assertEqual(audit.score_to_severity(4.0), "MEDIUM")
        self.assertEqual(audit.score_to_severity(7.0), "HIGH")
        self.assertEqual(audit.score_to_severity(9.0), "CRITICAL")

    def test_cvss_v3_vector_is_scored(self):
        score = audit.score_to_number("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

        self.assertEqual(score, 9.8)
        self.assertEqual(audit.score_to_severity(score), "CRITICAL")

    def test_filter_findings_splits_threshold_and_unranked(self):
        findings = [
            audit.Finding(
                package="a",
                version="1",
                vuln_id="HIGH-1",
                aliases=(),
                summary="",
                details="",
                severity="HIGH",
                score=7.0,
                fixed_versions=(),
                references=(),
            ),
            audit.Finding(
                package="b",
                version="1",
                vuln_id="LOW-1",
                aliases=(),
                summary="",
                details="",
                severity="LOW",
                score=1.0,
                fixed_versions=(),
                references=(),
            ),
            audit.Finding(
                package="c",
                version="1",
                vuln_id="UNRANKED-1",
                aliases=(),
                summary="",
                details="",
                severity=None,
                score=None,
                fixed_versions=(),
                references=(),
            ),
        ]

        ranked, unranked = audit.filter_findings(findings, "HIGH")

        self.assertEqual([finding.vuln_id for finding in ranked], ["HIGH-1"])
        self.assertEqual([finding.vuln_id for finding in unranked], ["UNRANKED-1"])


class OsvParsingTests(unittest.TestCase):
    def test_parse_osv_results_extracts_cves_severity_and_fixed_versions(self):
        packages = [audit.Package(name="django", version="2.2.0")]
        osv_results = [
            {
                "vulns": [
                    {
                        "id": "PYSEC-2020-1",
                        "aliases": ["CVE-2020-1234", "GHSA-abcd"],
                        "summary": "Example issue",
                        "severity": [
                            {
                                "type": "CVSS_V3",
                                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        ],
                        "affected": [
                            {
                                "package": {"name": "Django", "ecosystem": "PyPI"},
                                "ranges": [
                                    {
                                        "type": "ECOSYSTEM",
                                        "events": [
                                            {"introduced": "0"},
                                            {"fixed": "2.2.24"},
                                        ],
                                    }
                                ],
                            }
                        ],
                        "references": [{"url": "https://example.test/advisory"}],
                    }
                ]
            }
        ]

        findings = audit.parse_osv_results(packages, osv_results)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.cve_ids, ("CVE-2020-1234",))
        self.assertEqual(finding.severity, "CRITICAL")
        self.assertEqual(finding.score, 9.8)
        self.assertEqual(finding.fixed_versions, ("2.2.24",))

    def test_hydrate_osv_results_fetches_full_vulnerability_records(self):
        cache = {}

        with mock.patch.object(
            audit,
            "fetch_json",
            return_value={
                "id": "GHSA-6mq8-rvhq-8wgg",
                "aliases": ["CVE-2025-69223"],
                "summary": "AIOHTTP zip bomb",
                "database_specific": {"severity": "HIGH"},
            },
        ) as fetch_json:
            results = audit.hydrate_osv_results(
                [{"vulns": [{"id": "GHSA-6mq8-rvhq-8wgg", "modified": "ignored"}]}],
                "https://api.osv.dev/v1/querybatch",
                cache,
            )

        self.assertEqual(
            results[0]["vulns"][0]["aliases"],
            ["CVE-2025-69223"],
        )
        fetch_json.assert_called_once_with(
            "https://api.osv.dev/v1/vulns/GHSA-6mq8-rvhq-8wgg"
        )


class ReportTests(unittest.TestCase):
    def test_markdown_report_includes_no_findings_and_unranked_sections(self):
        report = audit.render_markdown_report(
            packages=[audit.Package(name="requests", version="2.31.0")],
            threshold_findings=[],
            unranked_findings=[
                audit.Finding(
                    package="requests",
                    version="2.31.0",
                    vuln_id="PYSEC-X",
                    aliases=("GHSA-x",),
                    summary="Unranked issue",
                    details="",
                    severity=None,
                    score=None,
                    fixed_versions=(),
                    references=(),
                )
            ],
            input_files=[Path("requirements.in")],
            python_version="3.11",
            platform="linux",
            min_severity="HIGH",
            cve_only=False,
            generated_at="2026-07-01T00:00:00+00:00",
        )

        self.assertIn("No ranked findings met the selected severity threshold.", report)
        self.assertIn("## Unranked Findings", report)
        self.assertIn("PYSEC-X", report)


class CliSmokeTests(unittest.TestCase):
    def test_main_uses_resolver_and_osv_with_json_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            req = temp_path / "requirements.in"
            req.write_text("requests\n", encoding="utf-8")
            json_output = temp_path / "report.json"

            with mock.patch.object(
                audit,
                "resolve_dependencies",
                return_value=([audit.Package(name="requests", version="2.31.0")], "requests==2.31.0\n"),
            ), mock.patch.object(
                audit,
                "query_osv",
                return_value=[
                    {
                        "vulns": [
                            {
                                "id": "GHSA-test",
                                "aliases": ["CVE-2026-0001"],
                                "summary": "Test issue",
                                "database_specific": {"severity": "HIGH"},
                            }
                        ]
                    }
                ],
            ):
                with redirect_stdout(StringIO()):
                    exit_code = audit.main(
                        [
                            "--requirement",
                            str(req),
                            "--python-version",
                            "3.11",
                            "--min-severity",
                            "HIGH",
                        "--json",
                        str(json_output),
                        "--cve-only",
                    ]
                )

            self.assertEqual(exit_code, 1)
            payload = json.loads(json_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["dependencies"][0]["name"], "requests")
            self.assertEqual(payload["findings"][0]["id"], "GHSA-test")


if __name__ == "__main__":
    unittest.main()

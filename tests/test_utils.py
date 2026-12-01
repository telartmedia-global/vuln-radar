from datetime import timezone

from app.utils import (
    extract_cves,
    infer_severity,
    iso_z,
    make_item_key,
    parse_iso,
    strip_html,
    truncate,
    utcnow,
)


class TestExtractCves:
    def test_finds_and_deduplicates(self):
        text = "CVE-2024-12345 and cve-2024-12345 plus CVE-2023-9999."
        assert extract_cves(text) == ["CVE-2024-12345", "CVE-2023-9999"]

    def test_ignores_malformed_ids(self):
        assert extract_cves("CVE-24-1 CVE-2024-123 and 2024-12345") == []

    def test_empty_input(self):
        assert extract_cves("") == []


class TestInferSeverity:
    def test_cvss_score_wins(self):
        severity, score = infer_severity("CVSS base score of 9.8 allows RCE")
        assert (severity, score) == ("critical", 9.8)

    def test_cvss_high(self):
        assert infer_severity("CVSS rating of 7.5") == ("high", 7.5)

    def test_cvss_zero_is_info(self):
        assert infer_severity("CVSS score: 0.0") == ("info", 0.0)

    def test_severity_label(self):
        assert infer_severity("Severity: MEDIUM") == ("medium", None)

    def test_textual_severity(self):
        assert infer_severity("A moderately critical issue")[0] == "medium"
        assert infer_severity("high-severity flaw")[0] == "high"

    def test_unknown_defaults_to_info(self):
        assert infer_severity("newsletter about patches") == ("info", None)

    def test_kev_minimum_is_high(self):
        assert infer_severity("newsletter about patches", is_kev=True)[0] == "high"
        assert infer_severity("Severity: critical", is_kev=True)[0] == "critical"


class TestTextHelpers:
    def test_strip_html_removes_scripts_and_tags(self):
        raw = "<script>alert(1)</script><p>Hello&nbsp;<b>world</b></p>"
        assert strip_html(raw) == "Hello world"

    def test_strip_html_truncates_on_word_boundary(self):
        result = strip_html("word " * 100, limit=40)
        assert result.endswith("\u2026")
        assert len(result) <= 41

    def test_truncate(self):
        assert truncate("abcdef", 10) == "abcdef"
        assert truncate("abcdefghij", 5) == "abcd\u2026"
        assert truncate(None, 5) is None


class TestKeys:
    def test_item_key_is_stable(self):
        assert make_item_key("guid", "2024-01-01", "Title") == make_item_key(
            "guid", "2024-01-01", "Title"
        )

    def test_item_key_changes_with_input(self):
        assert make_item_key("a") != make_item_key("b")

    def test_item_key_handles_none(self):
        assert len(make_item_key(None, "x")) == 64


class TestTime:
    def test_iso_z_roundtrip(self):
        stamp = utcnow()
        rendered = iso_z(stamp)
        assert rendered.endswith("Z")
        parsed = parse_iso(rendered)
        assert parsed is not None
        assert parsed.tzinfo == timezone.utc
        assert abs((parsed - stamp).total_seconds()) < 1

    def test_parse_date_only(self):
        parsed = parse_iso("2024-05-06")
        assert parsed is not None and parsed.year == 2024

    def test_parse_invalid(self):
        assert parse_iso("not-a-date") is None
        assert parse_iso(None) is None

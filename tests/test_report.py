import json

from recon.report import build_report, summarize, write_json, write_markdown


def sample_report():
    sections = [
        {"name": "ports", "title": "Port scan", "kind": "ports",
         "items": [{"port": 22, "service": "ssh", "response_ms": 1.2, "banner": "SSH-2.0-OpenSSH_9.6"}],
         "findings": []},
        {"name": "headers", "title": "HTTP header audit", "kind": "headers",
         "record": {"requested_url": "https://example.com", "final_url": "https://example.com", "status": 200,
                    "headers": {}, "set_cookie": [], "https": True, "upgraded_to_https": False},
         "findings": [
             {"id": "missing-content-security-policy", "severity": "medium", "title": "Missing CSP", "evidence": "no CSP"},
             {"id": "banner-server", "severity": "info", "title": "Server banner", "evidence": "server: nginx"},
         ]},
    ]
    return build_report("example.com", sections)


def test_summarize_counts_every_severity():
    counts = summarize([{"severity": "high"}, {"severity": "high"}, {"severity": "info"}])
    assert counts["high"] == 2
    assert counts["info"] == 1
    assert counts["critical"] == 0


def test_build_report_has_metadata():
    report = sample_report()
    assert report["tool"] == "recon-toolkit"
    assert report["target"] == "example.com"
    assert report["summary"]["medium"] == 1
    assert len(report["sections"]) == 2


def test_write_json_round_trip(tmp_path):
    path = tmp_path / "reports" / "recon.json"
    write_json(sample_report(), str(path))
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["summary"]["info"] == 1


def test_write_markdown_contains_tables(tmp_path):
    path = tmp_path / "recon.md"
    write_markdown(sample_report(), str(path))
    text = path.read_text(encoding="utf-8")
    assert "# Recon report: example.com" in text
    assert "| 22 | ssh |" in text
    assert "MEDIUM" in text

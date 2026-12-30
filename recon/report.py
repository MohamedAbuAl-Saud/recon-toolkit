import json
import os
from datetime import datetime, timezone

from . import __version__

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

SEVERITY_LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def summarize(findings):
    counts = {level: 0 for level in SEVERITY_ORDER}
    for finding in findings:
        level = finding.get("severity", "info")
        counts[level] = counts.get(level, 0) + 1
    return counts


def flatten_findings(sections):
    findings = []
    for section in sections:
        findings.extend(section.get("findings", []))
    return findings


def build_report(target, sections, started_at=None):
    findings = flatten_findings(sections)
    return {
        "tool": "recon-toolkit",
        "version": __version__,
        "target": target,
        "generated_at": (started_at or datetime.now(timezone.utc)).isoformat(),
        "summary": summarize(findings),
        "sections": sections,
    }


def write_json(report, path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def markdown_findings(findings):
    if not findings:
        return ["_No findings._", ""]
    lines = ["| Severity | Finding | Evidence |", "| --- | --- | --- |"]
    ordered = sorted(findings, key=lambda item: SEVERITY_ORDER.index(item.get("severity", "info")))
    for finding in ordered:
        evidence = str(finding.get("evidence", "")).replace("|", "\\|")
        lines.append("| {} | {} | {} |".format(
            SEVERITY_LABELS.get(finding.get("severity", "info"), "INFO"),
            finding.get("title", "").replace("|", "\\|"),
            evidence,
        ))
    lines.append("")
    return lines


def section_to_markdown(section):
    lines = ["## {}".format(section["title"]), ""]
    if section.get("kind") == "ports":
        lines.extend(["| Port | Service | Response (ms) | Banner |", "| --- | --- | --- | --- |"])
        for item in section["items"]:
            banner = (item.get("banner") or "-").replace("|", "\\|")
            lines.append("| {} | {} | {} | {} |".format(item["port"], item["service"], item["response_ms"], banner))
        lines.append("")
        if not section["items"]:
            lines.extend(["_No open ports found._", ""])
    elif section.get("kind") == "subdomains":
        lines.extend(["| Host | Addresses |", "| --- | --- |"])
        for item in section["items"]:
            lines.append("| {} | {} |".format(item["host"], ", ".join(item["addresses"])))
        lines.append("")
        if not section["items"]:
            lines.extend(["_No subdomains resolved._", ""])
    elif section.get("kind") == "headers":
        record = section["record"]
        lines.extend([
            "Requested: `{}`".format(record["requested_url"]),
            "",
            "Final: `{}` (HTTP {})".format(record["final_url"], record["status"]),
            "",
        ])
    lines.extend(markdown_findings(section.get("findings", [])))
    return lines


def write_markdown(report, path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    lines = [
        "# Recon report: {}".format(report["target"]),
        "",
        "Generated {} by {} {}".format(report["generated_at"], report["tool"], report["version"]),
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for level in SEVERITY_ORDER:
        lines.append("| {} | {} |".format(SEVERITY_LABELS[level], report["summary"].get(level, 0)))
    lines.append("")
    for section in report["sections"]:
        lines.extend(section_to_markdown(section))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines).rstrip() + "\n")
    return path

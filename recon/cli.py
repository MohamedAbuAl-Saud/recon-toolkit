import argparse
import sys

from . import __version__
from .headers import audit_url
from .portscan import TOP_PORTS, parse_ports, scan_host
from .report import build_report, write_json, write_markdown
from .subdomains import DEFAULT_WORDLIST, enumerate_subdomains
from .utils import ReconError, normalize_target


def add_output_options(parser):
    parser.add_argument("--json-out", help="write the JSON report to this path")
    parser.add_argument("--md-out", help="write the Markdown report to this path")
    parser.add_argument("--quiet", action="store_true", help="suppress the console summary")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="recon-toolkit",
        description="Port scanning, subdomain enumeration and HTTP header auditing in one CLI.",
        epilog='Mohamed Abu Al-Saud Izzat - Telegram @A_Y_TR - © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.',
    )
    parser.add_argument("--version", action="version", version="recon-toolkit " + __version__)
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="TCP connect port scan")
    scan.add_argument("target")
    scan.add_argument("--ports", default="top", help="'top', a range like 1-1024, or a list like 22,80,443")
    scan.add_argument("--timeout", type=float, default=1.0)
    scan.add_argument("--workers", type=int, default=100)
    scan.add_argument("--no-banner", action="store_true")
    add_output_options(scan)

    subdomains = commands.add_parser("subdomains", help="resolve subdomains from a wordlist and certificate transparency")
    subdomains.add_argument("target")
    subdomains.add_argument("--wordlist", help="file with one candidate label per line")
    subdomains.add_argument("--no-crt", action="store_true", help="skip certificate transparency lookups")
    subdomains.add_argument("--workers", type=int, default=40)
    subdomains.add_argument("--timeout", type=float, default=3.0)
    add_output_options(subdomains)

    headers = commands.add_parser("headers", help="HTTP security header audit")
    headers.add_argument("target")
    headers.add_argument("--timeout", type=float, default=15)
    add_output_options(headers)

    full = commands.add_parser("full", help="run every module and write one combined report")
    full.add_argument("target")
    full.add_argument("--ports", default="top")
    full.add_argument("--timeout", type=float, default=1.0)
    full.add_argument("--workers", type=int, default=100)
    full.add_argument("--no-crt", action="store_true")
    add_output_options(full)
    return parser


def port_section(target, ports_spec, timeout, workers, banner):
    ports = TOP_PORTS if ports_spec == "top" else parse_ports(ports_spec)
    host = normalize_target(target)
    open_ports = scan_host(host, ports, timeout=timeout, workers=workers, banner=banner)
    return {
        "name": "ports",
        "title": "Port scan ({})".format(host),
        "kind": "ports",
        "target": host,
        "ports_scanned": len(ports),
        "items": open_ports,
        "findings": [],
    }


def subdomain_section(target, wordlist_path, use_crt, workers, timeout):
    domain = normalize_target(target)
    wordlist = DEFAULT_WORDLIST
    if wordlist_path:
        with open(wordlist_path, "r", encoding="utf-8") as handle:
            wordlist = [line.strip() for line in handle if line.strip()]
    found = enumerate_subdomains(domain, wordlist=wordlist, workers=workers, use_crt=use_crt, timeout=timeout)
    return {
        "name": "subdomains",
        "title": "Subdomain enumeration ({})".format(domain),
        "kind": "subdomains",
        "target": domain,
        "candidates": len(wordlist),
        "items": found,
        "findings": [],
    }


def header_section(target, timeout):
    result = audit_url(target, timeout=timeout)
    record = result["record"]
    return {
        "name": "headers",
        "title": "HTTP header audit ({})".format(record["final_url"]),
        "kind": "headers",
        "record": record,
        "findings": result["findings"],
    }


def print_summary(report):
    summary = report["summary"]
    print("target: {}".format(report["target"]))
    for section in report["sections"]:
        if section["kind"] == "ports":
            print("open ports: {}".format(len(section["items"])))
            for item in section["items"]:
                banner = " | " + item["banner"] if item.get("banner") else ""
                print("  {}/tcp {}{}".format(item["port"], item["service"], banner))
        elif section["kind"] == "subdomains":
            print("resolved subdomains: {}".format(len(section["items"])))
            for item in section["items"]:
                print("  {} -> {}".format(item["host"], ", ".join(item["addresses"])))
        elif section["kind"] == "headers":
            record = section["record"]
            print("http: {} ({})".format(record["status"], record["final_url"]))
            for finding in section["findings"]:
                print("  {:<6} {}: {}".format(finding["severity"].upper(), finding["id"], finding["title"]))
    print("findings: critical={} high={} medium={} low={} info={}".format(
        summary.get("critical", 0), summary.get("high", 0), summary.get("medium", 0),
        summary.get("low", 0), summary.get("info", 0)))


def run(args):
    sections = []
    if args.command == "scan":
        sections.append(port_section(args.target, args.ports, args.timeout, args.workers, not args.no_banner))
    elif args.command == "subdomains":
        sections.append(subdomain_section(args.target, args.wordlist, not args.no_crt, args.workers, args.timeout))
    elif args.command == "headers":
        sections.append(header_section(args.target, args.timeout))
    elif args.command == "full":
        sections.append(port_section(args.target, args.ports, args.timeout, args.workers, True))
        sections.append(subdomain_section(args.target, None, not args.no_crt, args.workers, 3.0))
        sections.append(header_section(args.target, 15))
    report = build_report(normalize_target(args.target), sections)
    if args.json_out:
        write_json(report, args.json_out)
    if args.md_out:
        write_markdown(report, args.md_out)
    if not args.quiet:
        print_summary(report)
    return report


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        run(args)
    except (ReconError, ValueError, OSError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

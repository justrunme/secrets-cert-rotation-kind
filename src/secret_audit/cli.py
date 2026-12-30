"""Command line interface for k8s-secret-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from secret_audit.exporter import serve_exporter
from secret_audit.formatters import format_json, format_sarif, format_table
from secret_audit.models import SEVERITY_ORDER, ScanReport, severity_at_least
from secret_audit.scanner import parse_tls_target_flag, running_in_cluster, scan_cluster

FORMATTERS = {
    "table": format_table,
    "json": format_json,
    "sarif": format_sarif,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k8s-secret-audit",
        description=(
            "Detect Kubernetes workloads that keep stale Secrets or TLS "
            "certificates after rotation."
        ),
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--namespace", help="Namespace to scan. Defaults to default.")
    scope.add_argument(
        "--all-namespaces",
        action="store_true",
        help="Scan every namespace the credentials can list.",
    )
    parser.add_argument("--kubeconfig", help="Path to a kubeconfig file.")
    parser.add_argument(
        "--in-cluster",
        action="store_true",
        help=(
            "Use in-cluster service account credentials. Auto-detected when "
            "KUBERNETES_SERVICE_HOST is set."
        ),
    )
    parser.add_argument(
        "--expiry-warn-days",
        type=int,
        default=14,
        help="Warn when a TLS certificate expires within this many days.",
    )
    parser.add_argument(
        "--tls-target",
        action="append",
        default=[],
        metavar="NS/SVC:PORT=SECRET@HOST:PORT",
        help=(
            "Probe a TLS endpoint through an explicit host and port. "
            "Repeatable. Format: ns/svc:port=secret@host:port"
        ),
    )
    parser.add_argument(
        "--skip-tls-probe",
        action="store_true",
        help="Skip live TLS handshakes against Services.",
    )
    parser.add_argument(
        "--emit-events",
        action="store_true",
        help="Emit Warning Kubernetes Events for critical and high findings.",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Output format. Default: table.",
    )
    parser.add_argument("--output", help="Write the report to this file instead of stdout.")
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_ORDER,
        help="Exit with status 2 when any finding is at this severity or higher.",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Run the Prometheus exporter instead of a one-shot scan.",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Exporter bind address. Default: 0.0.0.0.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=9108,
        help="Exporter listen port. Default: 9108.",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=30,
        help="Exporter rescan interval in seconds. Default: 30.",
    )
    return parser


def run_scan(args: argparse.Namespace) -> ScanReport:
    for item in args.tls_target:
        parse_tls_target_flag(item)
    in_cluster: Optional[bool]
    if args.in_cluster or running_in_cluster():
        in_cluster = True
    else:
        in_cluster = None
    return scan_cluster(
        namespace=args.namespace,
        all_namespaces=args.all_namespaces,
        kubeconfig=args.kubeconfig,
        in_cluster=in_cluster,
        expiry_warn_days=args.expiry_warn_days,
        tls_targets=args.tls_target,
        skip_tls_probe=args.skip_tls_probe,
        emit_events=args.emit_events,
    )


def exit_code_for(report: ScanReport, fail_on: Optional[str]) -> int:
    if not fail_on:
        return 0
    for finding in report.findings:
        if severity_at_least(finding.severity, fail_on):
            return 2
    return 0


def render_report(report: ScanReport, fmt: str) -> str:
    return FORMATTERS[fmt](report)


def write_output(text: str, output: Optional[str]) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        return
    sys.stdout.write(text)


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.serve:

        def scan_fn() -> ScanReport:
            return run_scan(args)

        serve_exporter(
            scan_fn,
            host=args.host,
            port=args.port,
            interval=args.interval,
        )
        raise SystemExit(0)

    try:
        report = run_scan(args)
    except Exception as exc:  # noqa: BLE001 - CLI surfaces scan errors
        sys.stderr.write(f"k8s-secret-audit: {exc}\n")
        raise SystemExit(1)

    write_output(render_report(report, args.format), args.output)
    raise SystemExit(exit_code_for(report, args.fail_on))


if __name__ == "__main__":
    main()

"""CLI runner ('attack-graph') for log reconstruction, STIX/HTML export, and benchmarking."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from attack_graph.benchmark import format_benchmark_markdown, run_benchmark
from attack_graph.exporters import export_html, export_markdown, export_stix_bundle
from attack_graph.graph import reconstruct_from_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="attack-graph",
        description="Cross-source incident timeline and causal kill-chain graph reconstructor.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rec = sub.add_parser("reconstruct", help="Ingest a log directory and reconstruct causal attack graphs.")
    p_rec.add_argument("directory", help="Directory containing nginx, auth.log, cloudtrail, or k8s logs.")
    p_rec.add_argument("--format", choices=["markdown", "json", "stix", "html"], default="markdown")
    p_rec.add_argument("--output", default=None, help="Optional output file path.")

    p_bench = sub.add_parser("benchmark", help="Run the 6-campaign cross-source reconstruction benchmark.")
    p_bench.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_bench.add_argument("--min-recall", type=float, default=1.0)
    p_bench.add_argument("--min-precision", type=float, default=1.0)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "reconstruct":
        report = reconstruct_from_directory(args.directory)
        if args.format == "json":
            rendered = report.model_dump_json(indent=2)
        elif args.format == "stix":
            rendered = json.dumps(export_stix_bundle(report), indent=2)
        elif args.format == "html":
            rendered = export_html(report)
        else:
            rendered = export_markdown(report)

        if args.output:
            out = Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.format} attack-graph output -> {out}")
        else:
            print(rendered)
        return 0

    if args.cmd == "benchmark":
        summary = run_benchmark()
        if args.format == "json":
            print(summary.model_dump_json(indent=2))
        else:
            print(format_benchmark_markdown(summary))
        ok = summary.campaign_recall >= args.min_recall and summary.campaign_precision >= args.min_precision
        return 0 if ok else 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

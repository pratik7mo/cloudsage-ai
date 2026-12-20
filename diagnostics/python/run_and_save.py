"""CLI: collect a CloudSage snapshot, run analyzer.py, and persist to PostgreSQL."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from typing import Any

DIAGNOSTICS_DIR = Path(__file__).resolve().parent
DIAGNOSTICS_SRC = DIAGNOSTICS_DIR / "src"
COLLECTOR_ROOT = DIAGNOSTICS_DIR.parents[1] / "collectors" / "aws-python"

if str(DIAGNOSTICS_SRC) not in sys.path:
    sys.path.insert(0, str(DIAGNOSTICS_SRC))

import analyzer  # noqa: E402
from db.repository import get_diagnostic_run, save_diagnostic_run  # noqa: E402


def _collect_via_collector(*, use_sample_data: bool) -> dict[str, Any]:
    """Import collectors/aws-python/src/main.py cleanly as package `src`."""
    if str(COLLECTOR_ROOT) not in sys.path:
        sys.path.insert(0, str(COLLECTOR_ROOT))
    collector_main = importlib.import_module("src.main")
    return collector_main.collect_snapshot(use_sample_data=use_sample_data)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run CloudSage diagnostics and save results to PostgreSQL."
    )
    parser.add_argument(
        "--snapshot-file",
        type=Path,
        help="Optional path to a pre-collected normalized snapshot JSON file.",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Collect from live AWS (USE_SAMPLE_DATA=false) instead of sample data.",
    )
    parser.add_argument(
        "--no-snapshot-json",
        action="store_true",
        help="Skip storing snapshot_json in diagnostic_runs to keep rows compact.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full persisted run (including hydrated findings) as JSON.",
    )
    args = parser.parse_args()

    if args.snapshot_file:
        snapshot = json.loads(args.snapshot_file.read_text(encoding="utf-8"))
    else:
        snapshot = _collect_via_collector(use_sample_data=not args.live)

    result = analyzer.analyze_snapshot(snapshot)
    run_id = save_diagnostic_run(
        result,
        snapshot=snapshot,
        store_snapshot_json=not args.no_snapshot_json,
    )

    if args.json:
        persisted = get_diagnostic_run(run_id)
        print(json.dumps(persisted, indent=2))
    else:
        print(
            json.dumps(
                {
                    "run_id": run_id,
                    "account_id": result.get("account_id"),
                    "region": result.get("region"),
                    "source_mode": result.get("source_mode"),
                    "summary": result.get("summary"),
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

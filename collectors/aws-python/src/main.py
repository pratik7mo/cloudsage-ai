"""Entry point for collecting normalized AWS telemetry in offline or live mode."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from .live_collector import collect_live_snapshot
from .sample_collector import collect_sample_snapshot


def _load_dotenv_if_present() -> None:
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    env_path = Path(__file__).resolve().parents[1] / ".env"
    if env_path.exists():
        load_dotenv(env_path)


def collect_snapshot(
    *,
    use_sample_data: bool | None = None,
    region: str | None = None,
    profile_name: str | None = None,
    flow_log_group_name: str | None = None,
) -> dict[str, Any]:
    """Collect a normalized AWS telemetry snapshot in sample or live mode."""
    _load_dotenv_if_present()

    if use_sample_data is None:
        use_sample_data = os.getenv("USE_SAMPLE_DATA", "true").lower() == "true"

    if use_sample_data:
        return collect_sample_snapshot()

    resolved_region = region or os.getenv("AWS_REGION", "ap-south-1")
    resolved_profile = profile_name if profile_name is not None else os.getenv("AWS_PROFILE")
    resolved_log_group = (
        flow_log_group_name
        if flow_log_group_name is not None
        else os.getenv("FLOW_LOG_GROUP_NAME")
    )
    return collect_live_snapshot(
        region=resolved_region,
        profile_name=resolved_profile,
        flow_log_group_name=resolved_log_group,
    )


def _format_summary(snapshot: dict[str, Any]) -> str:
    resources = snapshot.get("resources", {})
    counts = ", ".join(f"{name}={len(items)}" for name, items in resources.items())
    return (
        f"Collected [{snapshot.get('source_mode')}] snapshot for account "
        f"{snapshot.get('account_id')} in {snapshot.get('region')}: "
        f"{counts}, alerts={len(snapshot.get('alerts', []))}, "
        f"flow_logs={len(snapshot.get('flow_logs', []))}, "
        f"dns_lookups={len(snapshot.get('dns_lookups', []))}."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="CloudSage AI AWS Collector")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full normalized JSON snapshot to stdout.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional file path to write the normalized JSON snapshot.",
    )
    args = parser.parse_args()

    snapshot = collect_snapshot()

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(snapshot, indent=2))
    else:
        print(_format_summary(snapshot))


if __name__ == "__main__":
    main()

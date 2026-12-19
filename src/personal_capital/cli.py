"""CLI entrypoint for personal_capital (`pc`). Expanded across incremental milestones."""

from __future__ import annotations

import argparse
import json
import sys
from typing import TYPE_CHECKING

from personal_capital.routes import ROUTE_CATALOG

if TYPE_CHECKING:
    from collections.abc import Sequence


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pc",
        description="Anti-bot-aware Empower Personal Dashboard (ira.empower-retirement.com) CLI",
    )
    sub = parser.add_subparsers(dest="command")

    routes_cmd = sub.add_parser("routes", help="List cataloged Empower RPC routes and safety tiers")
    routes_cmd.add_argument(
        "--domain",
        help="Filter routes by domain (e.g. accounts, transactions, investments, planners)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "routes":
        items = [
            {
                "path": spec.path,
                "domain": spec.domain,
                "action": spec.action,
                "safety": spec.safety.value,
            }
            for spec in ROUTE_CATALOG.values()
            if not args.domain or spec.domain == args.domain
        ]
        sys.stdout.write(json.dumps({"count": len(items), "routes": items}, indent=2) + "\n")
        return 0

    parser.print_help(sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

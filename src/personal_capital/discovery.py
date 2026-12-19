"""Offline static SPA JS/HAR bundle route extractor and `ROUTE_CATALOG` diff scanner.

Extracts Empower `/api/<service>/<action>` endpoints from downloaded JavaScript bundles,
HTML shells, source maps, or HAR exports without probing live servers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from personal_capital.enums import EndpointSafety, RawFieldInclusion, RouteCatalogMatch
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.routes import ROUTE_CATALOG, RouteSpec, normalize_rpc_path
from personal_capital.serialization import serialize_model

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

_DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024

_SCANNABLE_SUFFIXES: frozenset[str] = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".html", ".htm", ".json", ".har", ".map", ".txt"}
)

_KNOWN_SERVICES: tuple[str, ...] = (
    "account",
    "auth",
    "completeness",
    "credential",
    "empower",
    "esog",
    "fastlink",
    "filecabinet",
    "financialplanner",
    "fptopic",
    "fundfee",
    "invest",
    "login",
    "message",
    "milestone",
    "mtr",
    "newaccount",
    "pcbmicrodeposit",
    "person",
    "profile",
    "search",
    "site",
    "strategy",
    "transaction",
    "transactioncategory",
    "transactiontag",
    "transfer",
)

# Matches `/api/<service>/<action>[/<sub1>[/<sub2>]]` inside quotes, backticks, or full URLs.
_EXPLICIT_API_PATH_RE = re.compile(
    r"""(?:https?://[A-Za-z0-9.-]+)?/api/([A-Za-z][A-Za-z0-9_-]{1,40}(?:/[A-Za-z][A-Za-z0-9_-]{1,64}){1,3})(?=[`'\"?#\s),;\]}]|$)"""
)

# Matches quoted service-relative routes like `"/newaccount/getAccounts2"` or `"invest/getQuotes"`
# used by SPA helper wrappers that prepend `/api/` automatically.
_SERVICE_ALT = "|".join(re.escape(svc) for svc in _KNOWN_SERVICES)
_QUOTED_SERVICE_ROUTE_RE = re.compile(
    rf"""[`'\"]/?((?:{_SERVICE_ALT})/[A-Za-z][A-Za-z0-9_-]{{1,64}}(?:/[A-Za-z][A-Za-z0-9_-]{{1,64}}){{0,2}})[`'\"]"""
)

_FORBIDDEN_KEYWORDS: tuple[str, ...] = (
    "submittransfer",
    "canceltransfer",
    "createtransfer",
    "executetransfer",
    "executetransaction",
    "submitorder",
    "placeorder",
    "rebalance",
    "fundtofund",
    "microdeposit",
    "deleteuser",
    "closeuseraccount",
)

_READ_ACTION_PREFIXES: tuple[str, ...] = (
    "get",
    "list",
    "search",
    "query",
    "keepalive",
    "compare",
    "fetch",
)


def infer_route_safety(normalized_path: str) -> EndpointSafety:
    """Heuristically classify an uncataloged Empower RPC route conservatively."""
    compact_lower = normalized_path.lower().replace("_", "").replace("-", "")
    for marker in _FORBIDDEN_KEYWORDS:
        if marker in compact_lower:
            return EndpointSafety.FORBIDDEN_MONEY_MOVEMENT

    segments = [seg for seg in normalized_path.split("/") if seg]
    first_seg = segments[0].lower() if segments else ""
    last_seg = segments[-1].lower() if segments else ""

    if first_seg in ("auth", "login", "credential"):
        if last_seg.startswith(("querysession", "keepalive", "get")):
            return EndpointSafety.READ
        return EndpointSafety.AUTH_FLOW

    if last_seg.startswith(_READ_ACTION_PREFIXES):
        return EndpointSafety.READ

    return EndpointSafety.DASHBOARD_MUTATION


@dataclass(frozen=True, slots=True)
class DiscoveredRoute:
    """One RPC route extracted from a static SPA bundle and compared with `ROUTE_CATALOG`."""

    path: str
    status: RouteCatalogMatch
    catalog_path: str | None
    domain: str | None
    safety: EndpointSafety | None
    inferred_safety: EndpointSafety
    sources: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RouteDiscoveryReport:
    """Summary of offline SPA bundle scanning and diffing against `ROUTE_CATALOG`."""

    scanned_files: int
    discovered_count: int
    cataloged_matches: tuple[DiscoveredRoute, ...]
    uncataloged_routes: tuple[DiscoveredRoute, ...]
    case_drift_routes: tuple[DiscoveredRoute, ...]
    missing_from_bundle: tuple[RouteSpec, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the discovery report into a deterministic JSON-ready dictionary."""
        from personal_capital._typing import is_str_dict

        serialized = serialize_model(self, raw_inclusion=RawFieldInclusion.OMIT_RAW)
        return dict(serialized) if is_str_dict(serialized) else {}


def extract_routes_from_js_text(js_text: str) -> tuple[str, ...]:
    """Extract canonicalized `/<service>/<action>` Empower RPC paths from static JS/HAR text."""
    found: set[str] = set()
    for match in _EXPLICIT_API_PATH_RE.finditer(js_text):
        candidate = "/" + match.group(1)
        try:
            canonical = normalize_rpc_path(candidate)
        except EmpowerConfigurationError:
            continue
        first_seg = canonical.split("/", 2)[1].lower()
        if first_seg in _KNOWN_SERVICES:
            found.add(canonical)

    for match in _QUOTED_SERVICE_ROUTE_RE.finditer(js_text):
        candidate = "/" + match.group(1)
        try:
            canonical = normalize_rpc_path(candidate)
        except EmpowerConfigurationError:
            continue
        found.add(canonical)

    return tuple(sorted(found))


def _collect_scannable_files(paths: Sequence[Path], *, max_file_bytes: int) -> list[Path]:
    if not paths:
        raise EmpowerConfigurationError("At least one file or directory path is required.")
    if isinstance(max_file_bytes, bool) or max_file_bytes <= 0:
        raise EmpowerConfigurationError("max_file_bytes must be a positive integer.")

    collected: list[Path] = []
    seen_resolved: set[Path] = set()
    for raw_path in paths:
        expanded = raw_path.expanduser()
        if not expanded.exists():
            raise EmpowerConfigurationError(f"Bundle scan target does not exist: {expanded}")
        if expanded.is_file():
            resolved = expanded.resolve()
            if resolved.stat().st_size > max_file_bytes:
                raise EmpowerConfigurationError(
                    f"File {expanded} exceeds max_file_bytes ({max_file_bytes})."
                )
            if resolved not in seen_resolved:
                seen_resolved.add(resolved)
                collected.append(expanded)
            continue

        for child in sorted(expanded.rglob("*")):
            if not child.is_file():
                continue
            if child.suffix.lower() not in _SCANNABLE_SUFFIXES:
                continue
            try:
                resolved = child.resolve()
                size = resolved.stat().st_size
            except OSError:
                continue
            if size > max_file_bytes or resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)
            collected.append(child)
    return collected


def scan_bundle_paths(
    paths: Sequence[Path],
    *,
    catalog: Mapping[str, RouteSpec] | None = None,
    max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
) -> RouteDiscoveryReport:
    """Scan local JS/HTML/HAR files or directories and diff routes against `ROUTE_CATALOG`."""
    active_catalog = catalog if catalog is not None else ROUTE_CATALOG
    lower_catalog: dict[str, RouteSpec] = {
        spec.path.lower(): spec for spec in active_catalog.values()
    }

    target_files = _collect_scannable_files(paths, max_file_bytes=max_file_bytes)
    sources_by_route: dict[str, set[str]] = {}

    for file_path in target_files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise EmpowerConfigurationError(f"Failed reading {file_path}: {exc}") from exc
        for route in extract_routes_from_js_text(content):
            sources_by_route.setdefault(route, set()).add(file_path.name)

    cataloged: list[DiscoveredRoute] = []
    uncataloged: list[DiscoveredRoute] = []
    case_drift: list[DiscoveredRoute] = []
    matched_catalog_lowers: set[str] = set()

    for route in sorted(sources_by_route):
        route_sources = tuple(sorted(sources_by_route[route]))
        inferred = infer_route_safety(route)
        exact = active_catalog.get(route)
        if exact is not None:
            matched_catalog_lowers.add(exact.path.lower())
            cataloged.append(
                DiscoveredRoute(
                    path=route,
                    status=RouteCatalogMatch.CATALOGED,
                    catalog_path=exact.path,
                    domain=exact.domain,
                    safety=exact.safety,
                    inferred_safety=inferred,
                    sources=route_sources,
                )
            )
            continue

        ci_match = lower_catalog.get(route.lower())
        if ci_match is not None:
            matched_catalog_lowers.add(ci_match.path.lower())
            case_drift.append(
                DiscoveredRoute(
                    path=route,
                    status=RouteCatalogMatch.CASE_DRIFT,
                    catalog_path=ci_match.path,
                    domain=ci_match.domain,
                    safety=ci_match.safety,
                    inferred_safety=inferred,
                    sources=route_sources,
                )
            )
            continue

        uncataloged.append(
            DiscoveredRoute(
                path=route,
                status=RouteCatalogMatch.UNCATALOGED,
                catalog_path=None,
                domain=None,
                safety=None,
                inferred_safety=inferred,
                sources=route_sources,
            )
        )

    missing = tuple(
        sorted(
            (
                spec
                for spec in active_catalog.values()
                if spec.path.lower() not in matched_catalog_lowers
            ),
            key=lambda s: s.path,
        )
    )
    return RouteDiscoveryReport(
        scanned_files=len(target_files),
        discovered_count=len(sources_by_route),
        cataloged_matches=tuple(cataloged),
        uncataloged_routes=tuple(uncataloged),
        case_drift_routes=tuple(case_drift),
        missing_from_bundle=missing,
    )

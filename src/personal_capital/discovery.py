"""Offline static SPA JS/HAR bundle route extractor and `ROUTE_CATALOG` diff scanner.

Extracts Empower `/api/<service>/<action>` endpoints from downloaded JavaScript bundles,
HTML shells, source maps, or HAR exports without probing live servers.
"""

from __future__ import annotations

import functools
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_str_dict
from personal_capital.enums import EndpointSafety, RawFieldInclusion, RouteCatalogMatch
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.routes import ROUTE_CATALOG, RouteSpec, normalize_rpc_path
from personal_capital.serialization import serialize_model

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

_DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
_DEFAULT_MAX_FILES = 2_000
_DEFAULT_MAX_TOTAL_BYTES = 200 * 1024 * 1024
_DEFAULT_MAX_VISITED_ENTRIES = 25_000

_SCANNABLE_SUFFIXES: frozenset[str] = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".html", ".htm", ".json", ".har", ".map", ".txt"}
)

# Matches `/api/<service>/<action>[/<sub1>[/<sub2>[/<sub3>]]]` inside quotes, backticks, or URLs.
_EXPLICIT_API_PATH_RE = re.compile(
    r"""(?:https?://[A-Za-z0-9.-]+)?/api/([A-Za-z][A-Za-z0-9_-]{1,40}(?:/[A-Za-z][A-Za-z0-9_-]{1,64}){1,4})(?=[`'\"?#\s),;\]}]|$)"""
)

_FORBIDDEN_KEYWORDS: tuple[str, ...] = (
    "submittransfer",
    "canceltransfer",
    "createtransfer",
    "moneytransfer",
    "executetransfer",
    "executetransaction",
    "transfercheck",
    "captureaccountdetails",
    "submitorder",
    "placeorder",
    "receivetrades",
    "rebalance",
    "fundtofund",
    "microdeposit",
    "movecashgoal",
    "rollover",
    "submitenrollment",
    "savefunding",
    "deletefunding",
    "deleteuser",
    "closeuseraccount",
    "closemanagedcash",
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


def _derive_known_services(catalog: Mapping[str, RouteSpec]) -> tuple[str, ...]:
    services: set[str] = set()
    for spec in catalog.values():
        parts = [seg for seg in spec.path.split("/") if seg]
        if parts:
            services.add(parts[0].lower())
    return tuple(sorted(services))


@functools.lru_cache(maxsize=16)
def _compile_quoted_service_route_re(services: tuple[str, ...]) -> re.Pattern[str] | None:
    if not services:
        return None
    service_alt = "|".join(re.escape(svc) for svc in services)
    return re.compile(
        rf"""(?P<q>[`'\"])/?((?i:(?:{service_alt}))/[A-Za-z][A-Za-z0-9_-]{{1,64}}(?:/[A-Za-z][A-Za-z0-9_-]{{1,64}}){{0,3}})(?P=q)"""
    )


def infer_route_safety(normalized_path: str) -> EndpointSafety:
    """Heuristically classify an uncataloged Empower RPC route conservatively."""
    compact_lower = normalized_path.lower().replace("_", "").replace("-", "")
    for marker in _FORBIDDEN_KEYWORDS:
        if marker in compact_lower:
            return EndpointSafety.FORBIDDEN_MONEY_MOVEMENT

    segments = [seg for seg in normalized_path.split("/") if seg]
    lower_segments = [seg.lower() for seg in segments]
    first_seg = lower_segments[0] if lower_segments else ""
    last_seg = lower_segments[-1] if lower_segments else ""

    if "enrollment" in lower_segments and last_seg.startswith(("submit", "sign")):
        return EndpointSafety.FORBIDDEN_MONEY_MOVEMENT

    if first_seg in ("auth", "login", "credential", "totp"):
        if first_seg == "login" and last_seg.startswith(("querysession", "keepalive")):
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
        serialized = serialize_model(self, raw_inclusion=RawFieldInclusion.OMIT_RAW)
        return dict(serialized) if is_str_dict(serialized) else {}


def _extract_routes_with_compiled(
    js_text: str,
    *,
    known_services_set: frozenset[str],
    quoted_re: re.Pattern[str] | None,
) -> tuple[str, ...]:
    found: set[str] = set()
    for match in _EXPLICIT_API_PATH_RE.finditer(js_text):
        candidate = "/" + match.group(1)
        try:
            canonical = normalize_rpc_path(candidate)
        except EmpowerConfigurationError:
            continue
        first_seg = canonical.split("/", 2)[1].lower()
        if first_seg in known_services_set:
            found.add(canonical)

    if quoted_re is not None:
        for match in quoted_re.finditer(js_text):
            candidate = "/" + match.group(2)
            try:
                canonical = normalize_rpc_path(candidate)
            except EmpowerConfigurationError:
                continue
            found.add(canonical)

    return tuple(sorted(found))


def extract_routes_from_js_text(
    js_text: str,
    *,
    catalog: Mapping[str, RouteSpec] | None = None,
) -> tuple[str, ...]:
    """Extract canonicalized `/<service>/<action>` Empower RPC paths from static JS/HAR text."""
    active_catalog = catalog if catalog is not None else ROUTE_CATALOG
    known_services_tuple = _derive_known_services(active_catalog)
    return _extract_routes_with_compiled(
        js_text,
        known_services_set=frozenset(known_services_tuple),
        quoted_re=_compile_quoted_service_route_re(known_services_tuple),
    )


def _require_positive_limit(raw_value: object, *, field_name: str) -> int:
    if isinstance(raw_value, bool) or not isinstance(raw_value, int) or raw_value <= 0:
        raise EmpowerConfigurationError(f"{field_name} must be a positive integer.")
    return raw_value


def _raise_walk_error(exc: OSError) -> None:
    raise EmpowerConfigurationError(f"Failed traversing bundle directory: {exc}") from exc


def _collect_scannable_files(
    paths: Sequence[Path],
    *,
    max_file_bytes: int,
    max_files: int,
    max_total_bytes: int,
    max_visited_entries: int,
) -> list[Path]:
    if not paths:
        raise EmpowerConfigurationError("At least one file or directory path is required.")
    _require_positive_limit(max_file_bytes, field_name="max_file_bytes")
    _require_positive_limit(max_files, field_name="max_files")
    _require_positive_limit(max_total_bytes, field_name="max_total_bytes")
    _require_positive_limit(max_visited_entries, field_name="max_visited_entries")

    collected: list[Path] = []
    seen_resolved: set[Path] = set()
    seen_dirs: set[Path] = set()
    total_bytes = 0
    visited_entries = 0

    def _register_file(candidate: Path, *, resolved: Path, size: int) -> None:
        nonlocal total_bytes
        if resolved in seen_resolved:
            return
        if size > max_file_bytes:
            raise EmpowerConfigurationError(
                f"File {candidate} ({size} bytes) exceeds max_file_bytes ({max_file_bytes})."
            )
        if len(collected) >= max_files:
            raise EmpowerConfigurationError(
                f"Bundle scan exceeded max_files limit ({max_files}); narrow the target directory."
            )
        if total_bytes + size > max_total_bytes:
            raise EmpowerConfigurationError(
                f"Bundle scan exceeded max_total_bytes limit ({max_total_bytes})."
            )
        seen_resolved.add(resolved)
        total_bytes += size
        collected.append(candidate)

    for raw_path in paths:
        try:
            expanded = raw_path.expanduser()
            exists = expanded.exists()
            is_reg_file = expanded.is_file() if exists else False
            is_dir = expanded.is_dir() if exists and not is_reg_file else False
        except OSError as exc:
            raise EmpowerConfigurationError(f"Failed inspecting {raw_path}: {exc}") from exc

        if not exists:
            raise EmpowerConfigurationError(f"Bundle scan target does not exist: {expanded}")
        if is_reg_file:
            if expanded.suffix.lower() not in _SCANNABLE_SUFFIXES:
                raise EmpowerConfigurationError(
                    f"Unsupported bundle file extension {expanded.suffix!r} for {expanded}."
                )
            try:
                resolved = expanded.resolve()
                size = resolved.stat().st_size
            except OSError as exc:
                raise EmpowerConfigurationError(f"Failed inspecting {expanded}: {exc}") from exc
            _register_file(expanded, resolved=resolved, size=size)
            continue
        if not is_dir:
            raise EmpowerConfigurationError(
                f"Bundle scan target is neither a regular file nor a directory: {expanded}"
            )
        try:
            resolved_dir = expanded.resolve()
        except OSError as exc:
            raise EmpowerConfigurationError(f"Failed inspecting {expanded}: {exc}") from exc
        if resolved_dir in seen_dirs:
            continue
        seen_dirs.add(resolved_dir)

        for root_str, dirnames, filenames in os.walk(expanded, onerror=_raise_walk_error):
            visited_entries += 1 + len(dirnames) + len(filenames)
            if visited_entries > max_visited_entries:
                raise EmpowerConfigurationError(
                    f"Bundle scan exceeded directory traversal limit "
                    f"({max_visited_entries} entries); narrow the target directory."
                )
            dirnames.sort()
            filenames.sort()
            root_path = Path(root_str)
            for fname in filenames:
                child = root_path / fname
                if child.suffix.lower() not in _SCANNABLE_SUFFIXES:
                    continue
                try:
                    if not child.is_file():
                        continue
                    resolved = child.resolve()
                    size = resolved.stat().st_size
                except OSError as exc:
                    raise EmpowerConfigurationError(f"Failed inspecting {child}: {exc}") from exc
                _register_file(child, resolved=resolved, size=size)
    return collected


def scan_bundle_paths(
    paths: Sequence[Path],
    *,
    catalog: Mapping[str, RouteSpec] | None = None,
    max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    max_files: int = _DEFAULT_MAX_FILES,
    max_total_bytes: int = _DEFAULT_MAX_TOTAL_BYTES,
    max_visited_entries: int = _DEFAULT_MAX_VISITED_ENTRIES,
) -> RouteDiscoveryReport:
    """Scan local JS/HTML/HAR files or directories and diff routes against `ROUTE_CATALOG`."""
    active_catalog = catalog if catalog is not None else ROUTE_CATALOG
    lower_catalog: dict[str, RouteSpec] = {
        spec.path.lower(): spec for spec in active_catalog.values()
    }
    known_services_tuple = _derive_known_services(active_catalog)
    known_services_set = frozenset(known_services_tuple)
    quoted_re = _compile_quoted_service_route_re(known_services_tuple)

    target_files = _collect_scannable_files(
        paths,
        max_file_bytes=max_file_bytes,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
        max_visited_entries=max_visited_entries,
    )
    sources_by_route: dict[str, set[str]] = {}

    for file_path in target_files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise EmpowerConfigurationError(f"Failed reading {file_path}: {exc}") from exc
        routes = _extract_routes_with_compiled(
            content,
            known_services_set=known_services_set,
            quoted_re=quoted_re,
        )
        for route in routes:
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

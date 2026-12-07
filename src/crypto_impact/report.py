"""Impact reports: what an advisory touches, where, and who owns it (Markdown, JSON, SARIF)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from . import __version__
from .advisory import Advisory
from .cbom import DEPENDENCY_PREFIX
from .impact import AssetImpact, Status
from .model import CryptoAsset, RuntimeDefault
from .owners import OwnerRule, normalize_path, owners_for

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_ORDER = {Status.AFFECTED: 0, Status.POSSIBLY: 1, Status.PARTIAL: 2, Status.UNCLASSIFIED: 3}
_TITLES = {
    Status.AFFECTED: "Affected",
    Status.POSSIBLY: "Possibly affected (to verify)",
    Status.PARTIAL: "Hybrids with an affected component (still protected)",
    Status.UNCLASSIFIED: "Unclassified (what they rest on is unknown)",
}
_SARIF_LEVEL = {Status.AFFECTED: "error", Status.POSSIBLY: "warning", Status.PARTIAL: "note"}


@dataclass
class Inventory:
    """One input of a report: an envelope, a CBOM or certificates."""

    label: str
    assets: list[CryptoAsset]
    owner_rules: list[OwnerRule] = field(default_factory=list)
    scanners: list[tuple[str, str, str | None]] = field(default_factory=list)  # name, status, msg
    not_inspected: list[str] = field(default_factory=list)
    revision: str | None = None
    coverage_reported: bool = False

    @property
    def coverage(self) -> str:
        if self.not_inspected or any(status != "ok" for _, status, _ in self.scanners):
            return "incomplete"
        return "no-gaps-reported" if self.coverage_reported else "unknown"

    def coverage_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "coverage": self.coverage,
            "scanners": [{"name": n, "status": s, "message": m} for n, s, m in self.scanners],
            "not_inspected": self.not_inspected,
        }


@dataclass(frozen=True)
class Location:
    path: str
    line: int | None
    owners: tuple[str, ...]

    def __str__(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path


@dataclass
class Finding:
    status: Status
    input: str
    name: str
    asset_type: str
    rests_on: str
    confidence: str
    reasons: list[str]
    locations: list[Location]
    refs: list[str]
    dependency: str | None = None
    """Package the asset was found in ("paramiko 3.5.0"); None for the project's own code."""
    reachable: bool = True
    """False when no static import chain from the project reaches the dependency code."""
    dependency_path: str | None = None
    """How the project pulls it in when not directly: "pydantic 2.1 > email-validator 2.4 > ..."."""
    unresolved: tuple[str, ...] = ()
    runtime_defaults: dict[str, RuntimeDefault] = field(default_factory=dict)
    inventory_id: int = 0  # one-based position in Report.inventories; labels can repeat

    @property
    def owners(self) -> list[str]:
        return sorted({o for loc in self.locations for o in loc.owners})

    @property
    def import_sites(self) -> list[Location]:
        """For a dependency finding: the project lines that import the package."""
        return [loc for loc in self.locations if not loc.path.startswith(DEPENDENCY_PREFIX)]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "input": self.input,
            "name": self.name,
            "asset_type": self.asset_type,
            "rests_on": self.rests_on,
            "confidence": self.confidence,
            "dependency": self.dependency,
            "dependency_path": self.dependency_path,
            "reachable": self.reachable,
            "unresolved": list(self.unresolved),
            "runtime_defaults": self.runtime_defaults,
            "reasons": self.reasons,
            "owners": self.owners,
            "locations": [
                {"path": loc.path, "line": loc.line, "owners": list(loc.owners)}
                for loc in self.locations
            ],
            "refs": self.refs,
        }


@dataclass
class Report:
    advisory: Advisory
    inventories: list[Inventory]
    findings: list[Finding]
    generated_at: datetime

    def count(self, status: Status) -> int:
        return sum(f.status is status for f in self.findings)

    @property
    def assets_evaluated(self) -> int:
        return sum(len(i.assets) for i in self.inventories)


def build_report(
    advisory: Advisory, results: Sequence[tuple[Inventory, list[AssetImpact]]]
) -> Report:
    merged: dict[tuple, Finding] = {}
    for inventory_id, (inventory, impacts) in enumerate(results, 1):
        for impact in impacts:
            if not impact.needs_action:
                continue
            a = impact.asset
            locations = []
            for occ in a.occurrences:
                path = normalize_path(occ.location)
                in_dependency = path.startswith(DEPENDENCY_PREFIX)
                owners = () if in_dependency else owners_for(path, inventory.owner_rules)
                loc = Location(path, occ.line, owners)
                if loc not in locations:
                    locations.append(loc)
            dependency = a.details.get("dependency")
            reachable = a.details.get("reachable") != "false"
            key = (
                inventory_id,
                impact.status,
                a.name or a.ref,
                a.classification.rendered,
                tuple(locations),
                dependency,
                reachable,
            )
            if key in merged:  # the same asset reported by two scanners
                merged[key].refs.append(a.ref)
                continue
            merged[key] = Finding(
                status=impact.status,
                input=inventory.label,
                name=a.name or a.ref,
                asset_type=a.asset_type,
                rests_on=a.classification.rendered,
                confidence=a.classification.confidence,
                reasons=list(impact.reasons),
                locations=locations,
                refs=[a.ref],
                dependency=dependency,
                dependency_path=a.details.get("dependency_path"),
                reachable=reachable,
                unresolved=a.unresolved,
                runtime_defaults=a.runtime_defaults,
                inventory_id=inventory_id,
            )
    findings = sorted(
        merged.values(),
        key=lambda f: (
            _ORDER[f.status],
            f.input,
            f.dependency is not None,  # the project's own code first
            str(f.locations[0]) if f.locations else "~",
            f.name,
        ),
    )
    return Report(advisory, [i for i, _ in results], findings, datetime.now(UTC))


# ---------------------------------------------------------------------------- JSON
def to_json(report: Report) -> dict[str, Any]:
    adv = report.advisory
    return {
        "report_version": 0,
        "generated_at": report.generated_at.isoformat(),
        "tool": {"name": "crypto-impact", "version": __version__},
        "advisory": {"id": adv.id, "title": adv.title, "kind": adv.kind, "status": adv.status},
        "summary": {
            "assets_evaluated": report.assets_evaluated,
            **{s.value: report.count(s) for s in _ORDER},
        },
        "inputs": [
            {
                **i.coverage_dict(),
                "revision": i.revision,
                "assets": len(i.assets),
            }
            for i in report.inventories
        ],
        "findings": [f.to_dict() for f in report.findings],
    }


# ---------------------------------------------------------------------------- Markdown
def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _where(f: Finding, limit: int = 5) -> str:
    if not f.locations:
        return "*(no location reported)*"
    shown = ", ".join(f"`{loc}`" for loc in f.locations[:limit])
    more = len(f.locations) - limit
    return shown + (f" +{more} more" if more > 0 else "")


def _by_dependency(report: Report) -> list[str]:
    """One line per dependency with findings: what it uses, and where the project imports it."""
    deps: dict[str, list[Finding]] = {}
    for f in report.findings:
        if f.dependency:
            deps.setdefault(f.dependency, []).append(f)
    if not deps:
        return []
    lines = [
        f"## By dependency ({len(deps)})",
        "",
        "Packages the project imports, directly or through other packages, whose code contains "
        "these algorithms. *Reached*: a chain of static imports from the project leads to the "
        "module (this proves neither a runtime import nor a function call). *Elsewhere*: "
        "the package contains it, no static import reaches it (dynamic imports are not "
        "followed).",
        "",
        "| Dependency | Reached from the project | Elsewhere in the package | Pulled in through "
        "| Imported by the project at | Owners |",
        "|---|---|---|---|---|---|",
    ]
    for label in sorted(deps, key=str.lower):
        group = sorted(deps[label], key=lambda f: _ORDER[f.status])

        def names(items: list[Finding]) -> str:
            return ", ".join(dict.fromkeys(f"{f.name} ({f.status.value})" for f in items))

        reached = names([f for f in group if f.reachable]) or "—"
        elsewhere = names([f for f in group if not f.reachable]) or "—"
        sites = list(dict.fromkeys(loc for f in group for loc in f.import_sites))
        where = ", ".join(f"`{loc}`" for loc in sites[:5]) + (
            f" +{len(sites) - 5} more" if len(sites) > 5 else ""
        )
        owners = sorted({o for loc in sites for o in loc.owners})
        chain = group[0].dependency_path
        through = _cell(chain.rsplit(" > ", 1)[0]) if chain else "*(direct)*"
        lines.append(
            f"| **{_cell(label)}** | {_cell(reached)} | {_cell(elsewhere)} | {through} "
            f"| {where or '—'} "
            f"| {_cell(', '.join(owners)) or '—'} |"
        )
    return [*lines, ""]


def to_markdown(report: Report) -> str:
    adv = report.advisory
    lines = [
        f"# Impact of {adv.id}: {adv.title}",
        "",
        f"*{adv.kind} advisory, status `{adv.status}`; report generated "
        f"{report.generated_at:%Y-%m-%d %H:%M} UTC by crypto-impact {__version__}.*",
        "",
        f"**{report.count(Status.AFFECTED)} affected**, "
        f"{report.count(Status.POSSIBLY)} to verify, "
        f"{report.count(Status.PARTIAL)} hybrid(s) with an affected component, "
        f"{report.count(Status.UNCLASSIFIED)} unclassified, "
        f"out of {report.assets_evaluated} cryptographic asset(s) evaluated.",
        "",
    ]
    for status in _ORDER:
        group = [f for f in report.findings if f.status is status]
        if not group:
            continue
        lines += [
            f"## {_TITLES[status]} ({len(group)})",
            "",
            "| Asset | Rests on | Where | Owners | Notes |",
            "|---|---|---|---|---|",
        ]
        for f in group:
            notes = "; ".join(f.reasons)
            origin = f" · in dependency **{_cell(f.dependency)}**" if f.dependency else ""
            if f.dependency and not f.reachable:
                origin += " (not reached by the project's imports)"
            lines.append(
                f"| {_cell(f.name)} ({_cell(f.asset_type)}){origin} | `{_cell(f.rests_on)}` "
                f"| {_where(f)} | {_cell(', '.join(f.owners)) or '—'} | {_cell(notes)} |"
            )
        lines.append("")
    lines += _by_dependency(report)
    lines += ["## Coverage", ""]
    for inv in report.inventories:
        rev = f" @ `{inv.revision[:12]}`" if inv.revision else ""
        lines.append(
            f"- **{_cell(inv.label)}**{rev}: {len(inv.assets)} asset(s), coverage `{inv.coverage}`"
        )
        for name, status, message in inv.scanners:
            lines.append(f"  - scanner {name}: {status}" + (f" ({message})" if message else ""))
        for item in inv.not_inspected:
            lines.append(f"  - not inspected: {item}")
    lines += [
        "",
        "Only what the scanners can see is covered: a missing finding is not proof of absence.",
        "",
    ]
    if adv.remediation:
        lines += ["## Remediation", "", adv.remediation.summary.strip()]
        if adv.remediation.recommended:
            lines += ["", "Recommended: " + ", ".join(adv.remediation.recommended)]
        lines.append("")
    if adv.references:
        lines += ["## References", ""]
        lines += [f"- [{r.title or r.url}]({r.url})" for r in adv.references]
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------- SARIF
def to_sarif(report: Report) -> dict[str, Any]:
    """SARIF 2.1.0, one result per finding location (findings without location are left out)."""
    adv = report.advisory
    rule: dict[str, Any] = {
        "id": adv.id,
        "name": adv.id,
        "shortDescription": {"text": adv.title},
        "fullDescription": {"text": (adv.summary or adv.title).strip()},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["cryptography", adv.kind]},
    }
    if adv.remediation:
        rule["help"] = {"text": adv.remediation.summary.strip()}
    if adv.references:
        rule["helpUri"] = str(adv.references[0].url)
    results = []
    for f in report.findings:
        if f.status not in _SARIF_LEVEL:
            continue  # unclassified assets are listed in the JSON / Markdown reports only
        message = f"{f.name} rests on {f.rests_on}: {f.status.value}."
        if f.dependency:
            reach = "reached by static imports" if f.reachable else "not reached by static imports"
            message = f"Dependency {f.dependency} ({reach}) contains {message}"
        if f.reasons:
            message += " " + "; ".join(f.reasons) + "."
        # Code scanning can only point into the repository: for a dependency, the imports.
        for loc in f.import_sites if f.dependency else f.locations:
            physical: dict[str, Any] = {
                "artifactLocation": {"uri": loc.path, "uriBaseId": "%SRCROOT%"}
            }
            if loc.line and loc.line > 0:
                physical["region"] = {"startLine": loc.line}
            results.append(
                {
                    "ruleId": adv.id,
                    "level": _SARIF_LEVEL[f.status],
                    "message": {"text": message},
                    "locations": [{"physicalLocation": physical}],
                    "properties": {
                        "status": f.status.value,
                        "confidence": f.confidence,
                        "owners": list(loc.owners),
                        "unresolved": list(f.unresolved),
                        "runtime_defaults": f.runtime_defaults,
                        **(
                            {"dependency": f.dependency, "reachable": f.reachable}
                            if f.dependency
                            else {}
                        ),
                    },
                }
            )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "crypto-impact",
                        "version": __version__,
                        "rules": [rule],
                    }
                },
                "results": results,
                "properties": {"coverage": [i.coverage_dict() for i in report.inventories]},
            }
        ],
    }

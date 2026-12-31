"""Apify Store Actor Entrypoint - DACH Compliance X-Ray.

Audits DACH domains for BFSG / WCAG 2.2 AA quick-check failures, German
§ 5 DDG Impressum/Datenschutz/Barrierefreiheit link presence, and HTTP
security headers. Deterministic, stdlib HTML parsing, no JS execution.

Supports:
  - Apify Cloud runtime via `apify.Actor` (Pay-Per-Event billing, `Actor.charge`)
  - Local offline/CLI mode via `python3 -m src --local-input input.json --out-dir ./out`

Pay-Per-Event pricing (Apify retired fixed Rental pricing on 2026-09-30):
  - `apify-actor-start`: platform minimum, never charged by this code
  - `domain-audited`:    $0.05 per successfully fetched & audited domain
  - Blocked (`SSRF_BLOCKED`/`INVALID_URL`/`DNS_ERROR`), robots-skipped,
    bot-walled, and fetch-error targets are NEVER billed.

Input:
  - urls: ["https://example.com", ...] (bare domains accepted, upgraded to https://)
  - maxConcurrency: polite parallelism cap (default 5, hard cap 20)
  - timeoutSeconds: per-fetch timeout (default 10, hard cap 30)
  - inlinePages: [{url, html, headers}] scanned in-memory, no network, no billing
    (tests / smoke mode)
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import pathlib
import urllib.parse
from typing import Any, Awaitable, Callable

from .auditor import audit_html_and_headers
from .http_guard import (
    FetchResult,
    FetchSecurityError,
    RobotsCache,
    SSRFError,
    canonical_domain_key,
    normalize_and_validate_url,
    safe_fetch_https,
)
from .reports import build_domains_csv, build_issues_csv, render_html_report, render_text_report

EVENT_DOMAIN_AUDITED = "domain-audited"
EVENT_UNIT_PRICE_USD: dict[str, float] = {EVENT_DOMAIN_AUDITED: 0.05}

MAX_TARGETS_HARD_CAP = 200
AUDITED_STATUSES = ("AUDITED",)


class ChargeTracker:
    """Idempotent PPE charge tracker with optional local USD budget cap."""

    def __init__(
        self,
        charge_fn: Callable[[str, int, str], Awaitable[tuple[int, bool]]] | None = None,
        max_total_charge_usd: float = 0.0,
    ) -> None:
        self._charge_fn = charge_fn
        self._max_usd = max(0.0, float(max_total_charge_usd or 0.0))
        self._charged_keys: set[tuple[str, str]] = set()
        self._counts: dict[str, int] = {EVENT_DOMAIN_AUDITED: 0}
        self._estimated_usd = 0.0
        self._limit_hit = False

    def can_afford(self, event_name: str) -> bool:
        if self._limit_hit:
            return False
        unit = EVENT_UNIT_PRICE_USD.get(event_name, 0.0)
        if self._max_usd <= 0:
            return True
        return (self._estimated_usd + unit) <= self._max_usd + 1e-9

    async def charge_once(self, event_name: str, idempotency_key: str) -> bool:
        key = (event_name, idempotency_key)
        if key in self._charged_keys:
            return True
        if self._limit_hit or not self.can_afford(event_name):
            self._limit_hit = True
            return False
        if self._charge_fn is not None:
            charged_count, hit_limit = await self._charge_fn(event_name, 1, idempotency_key)
            if hit_limit:
                self._limit_hit = True
            if charged_count <= 0:
                return False
        self._charged_keys.add(key)
        self._counts[event_name] = self._counts.get(event_name, 0) + 1
        self._estimated_usd = round(self._estimated_usd + EVENT_UNIT_PRICE_USD.get(event_name, 0.0), 4)
        return True

    def summary(self) -> dict[str, Any]:
        return {
            "eventCounts": dict(self._counts),
            "unitPricesUsd": EVENT_UNIT_PRICE_USD,
            "estimatedGrossUsd": self._estimated_usd,
            "maxTotalChargeUsd": self._max_usd,
            "eventChargeLimitReached": self._limit_hit,
        }


def _now_iso(now: dt.datetime) -> str:
    return now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_targets(actor_input: dict[str, Any]) -> list[str]:
    """Raw URL string targets from `urls`, order-preserving, deduped by canonical host+path."""
    raw_items: list[str] = []
    for item in actor_input.get("urls") or ["https://example.com"]:
        if isinstance(item, str) and item.strip():
            raw_items.append(item.strip())
        elif isinstance(item, dict):
            u = item.get("url")
            if isinstance(u, str) and u.strip():
                raw_items.append(u.strip())
    cap_raw = actor_input.get("maxTargets")
    try:
        cap = int(cap_raw) if cap_raw is not None else MAX_TARGETS_HARD_CAP
    except (TypeError, ValueError):
        cap = MAX_TARGETS_HARD_CAP
    cap = max(1, min(cap, MAX_TARGETS_HARD_CAP))
    seen: set[str] = set()
    out: list[str] = []
    for raw in raw_items:
        try:
            norm, host, _ = normalize_and_validate_url(raw, resolve_dns=False)
            key = norm
        except FetchSecurityError:
            key = f"invalid:{raw}"
        if key in seen:
            continue
        seen.add(key)
        out.append(raw)
        if len(out) >= cap:
            break
    return out


def _empty_record(target: str, now: dt.datetime) -> dict[str, Any]:
    return {
        "target": target,
        "finalUrl": None,
        "status": "PENDING",
        "auditedAt": _now_iso(now),
        "complianceScore": None,
        "bfsgRisk": None,
        "criticalCount": 0,
        "highCount": 0,
        "mediumCount": 0,
        "lowCount": 0,
        "issueCount": 0,
        "checks": {},
        "issues": [],
        "httpStatus": None,
        "robotsStatus": None,
        "billedEvent": None,
        "errorCode": None,
        "errorMessage": None,
    }


def _apply_audit(record: dict[str, Any], audit: dict[str, Any]) -> None:
    record["complianceScore"] = audit["complianceScore"]
    record["bfsgRisk"] = audit["bfsgRisk"]
    record["checks"] = audit["checks"]
    record["issues"] = audit["issues"]
    record["issueCount"] = len(audit["issues"])
    record["criticalCount"] = sum(1 for i in audit["issues"] if i["severity"] == "CRITICAL")
    record["highCount"] = sum(1 for i in audit["issues"] if i["severity"] == "HIGH")
    record["mediumCount"] = sum(1 for i in audit["issues"] if i["severity"] == "MEDIUM")
    record["lowCount"] = sum(1 for i in audit["issues"] if i["severity"] == "LOW")


async def run_audit(
    actor_input: dict[str, Any],
    *,
    now: dt.datetime | None = None,
    charge_fn: Callable[[str, int, str], Awaitable[tuple[int, bool]]] | None = None,
    fetch_fn: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    ref_now = now or dt.datetime.now(dt.timezone.utc)
    fetch = fetch_fn or safe_fetch_https
    try:
        max_concurrency = int(actor_input.get("maxConcurrency", 5) or 5)
    except (TypeError, ValueError):
        max_concurrency = 5
    max_concurrency = max(1, min(max_concurrency, 20))
    try:
        timeout_s = float(actor_input.get("timeoutSeconds", 10) or 10)
    except (TypeError, ValueError):
        timeout_s = 10.0
    timeout_s = max(1.0, min(timeout_s, 30.0))
    respect_robots = bool(actor_input.get("respectRobotsTxt", True))
    max_charge_usd = 0.0
    try:
        max_charge_usd = max(0.0, float(actor_input.get("maxTotalChargeUsd", 0.0) or 0.0))
    except (TypeError, ValueError):
        max_charge_usd = 0.0
    tracker = ChargeTracker(charge_fn=charge_fn, max_total_charge_usd=max_charge_usd)
    robots = RobotsCache(fetcher=fetch) if respect_robots else None
    sem = asyncio.Semaphore(max_concurrency)

    records: list[dict[str, Any]] = []

    # Inline pages: no network, no billing (tests / smoke mode).
    for item in actor_input.get("inlinePages") or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "https://inline.local/")
        html_text = str(item.get("html", ""))
        headers = item.get("headers") if isinstance(item.get("headers"), dict) else {}
        record = _empty_record(url, ref_now)
        audit = audit_html_and_headers(html_text, headers or {}, final_url=url, requested_url=url)
        _apply_audit(record, audit)
        record["finalUrl"] = url
        record["status"] = "AUDITED"
        record["httpStatus"] = 200
        records.append(record)

    targets = collect_targets(actor_input) if ("urls" in actor_input or actor_input.get("urls") is not None) else []
    # Default: if neither urls nor inlinePages given, audit example.com (input_schema default).
    if not targets and not records:
        targets = ["https://example.com"]

    async def _audit_one(raw: str) -> dict[str, Any]:
        record = _empty_record(raw, ref_now)
        # SSRF / syntax gate first (no DNS, no network for blocked literals).
        try:
            normalized, entry_host, _ = normalize_and_validate_url(raw, resolve_dns=False)
        except SSRFError as exc:
            record["status"] = "SSRF_BLOCKED"
            record["errorCode"] = "SSRF_BLOCKED"
            record["errorMessage"] = str(exc)
            return record
        except FetchSecurityError as exc:
            record["status"] = "INVALID_URL"
            record["errorCode"] = "INVALID_URL"
            record["errorMessage"] = str(exc)
            return record
        record["target"] = normalized
        async with sem:
            if robots is not None:
                decision = await asyncio.to_thread(robots.check, normalized)
                record["robotsStatus"] = decision.status
                if not decision.allowed:
                    record["status"] = "SKIPPED_ROBOTS"
                    record["errorCode"] = decision.status
                    record["errorMessage"] = decision.note
                    return record
            if not tracker.can_afford(EVENT_DOMAIN_AUDITED):
                record["status"] = "BUDGET_SKIPPED"
                record["errorCode"] = "BUDGET_SKIPPED"
                record["errorMessage"] = "maxTotalChargeUsd budget reached before fetch"
                return record
            res = await asyncio.to_thread(fetch, normalized, timeout_s=timeout_s)
            record["httpStatus"] = res.status_code
            record["finalUrl"] = res.final_url
            if not res.ok:
                record["status"] = res.error_code or "FETCH_ERROR"
                record["errorCode"] = res.error_code
                record["errorMessage"] = res.error_message
                return record
            audit = audit_html_and_headers(
                res.text, res.headers, final_url=res.final_url or normalized, requested_url=normalized
            )
            _apply_audit(record, audit)
            record["status"] = "AUDITED"
            charged = await tracker.charge_once(EVENT_DOMAIN_AUDITED, normalized)
            record["billedEvent"] = EVENT_DOMAIN_AUDITED if charged else None
            return record

    if targets:
        fetched = await asyncio.gather(*[_audit_one(t) for t in targets])
        records.extend(fetched)

    # Deterministic order: score ascending (worst first), null scores last, then target.
    records_sorted = sorted(
        records,
        key=lambda r: (
            r["complianceScore"] is None,
            r["complianceScore"] if r["complianceScore"] is not None else 0,
            str(r["target"]),
        ),
    )
    audited = [r for r in records_sorted if r["status"] in AUDITED_STATUSES]
    scores = [r["complianceScore"] for r in audited if isinstance(r["complianceScore"], (int, float))]
    counts: dict[str, Any] = {
        "totalTargets": len(records_sorted),
        "audited": len(audited),
        "avgComplianceScore": round(sum(scores) / len(scores), 1) if scores else None,
        "highRiskCount": sum(1 for r in audited if r["bfsgRisk"] == "HIGH"),
        "mediumRiskCount": sum(1 for r in audited if r["bfsgRisk"] == "MEDIUM"),
        "lowRiskCount": sum(1 for r in audited if r["bfsgRisk"] == "LOW"),
        "totalIssues": sum(len(r["issues"]) for r in records_sorted),
        "billedCount": sum(1 for r in records_sorted if r["billedEvent"] == EVENT_DOMAIN_AUDITED),
        "byStatus": {},
    }
    for r in records_sorted:
        counts["byStatus"][r["status"]] = counts["byStatus"].get(r["status"], 0) + 1

    summary: dict[str, Any] = {
        "auditDate": ref_now.date().isoformat(),
        "auditedAt": _now_iso(ref_now),
        "counts": counts,
        "billing": tracker.summary(),
        "method": (
            "Deterministic heuristic over fetched HTML + response headers "
            "(BFSG/WCAG 2.2 AA quick-check, DDG legal links, security headers). "
            "No legal advice; manual audit required."
        ),
    }
    return {
        "datasetItems": records_sorted,
        "summary": summary,
        "domainsCsv": build_domains_csv(records_sorted),
        "issuesCsv": build_issues_csv(records_sorted),
        "textReport": render_text_report(summary, records_sorted),
        "htmlReport": render_html_report(summary, records_sorted),
    }


async def apify_main() -> None:
    """Run inside Apify Cloud platform runtime."""
    from apify import Actor

    async with Actor:
        actor_input = await Actor.get_input() or {}

        async def _charge(event_name: str, count: int, _idem_key: str) -> tuple[int, bool]:
            try:
                res = await Actor.charge(event_name=event_name, count=count)
            except Exception as exc:
                Actor.log.warning("Actor.charge(%s) failed: %s", event_name, exc)
                return (0, False)
            if res is None:
                return (count, False)
            charged_count = int(getattr(res, "charged_count", count))
            limit_hit = bool(getattr(res, "event_charge_limit_reached", False))
            return (charged_count, limit_hit)

        output = await run_audit(actor_input, charge_fn=_charge)
        if output["datasetItems"]:
            await Actor.push_data(output["datasetItems"])
        await Actor.set_value("DOMAIN_AUDIT.csv", output["domainsCsv"], content_type="text/csv")
        await Actor.set_value("ISSUES_DETAIL.csv", output["issuesCsv"], content_type="text/csv")
        await Actor.set_value("AUDIT_SUMMARY.json", output["summary"], content_type="application/json")
        await Actor.set_value("AUDIT_REPORT.html", output["htmlReport"], content_type="text/html")
        await Actor.set_value("AUDIT_REPORT.txt", output["textReport"], content_type="text/plain")
        cnt = output["summary"]["counts"]
        Actor.log.info(
            "Audit complete: targets=%d audited=%d avgScore=%s issues=%d billed=$%.2f",
            cnt["totalTargets"],
            cnt["audited"],
            cnt["avgComplianceScore"],
            cnt["totalIssues"],
            output["summary"]["billing"]["estimatedGrossUsd"],
        )


def cli_entry(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DACH Compliance X-Ray - Apify Actor")
    parser.add_argument("--local-input", help="Run locally using an input JSON file (skips Apify SDK)")
    parser.add_argument("--out-dir", help="Output directory for local mode artifacts")
    parser.add_argument("--today", help="Optional ISO date override (YYYY-MM-DD) for deterministic tests")
    args = parser.parse_args(argv)
    if not args.local_input:
        asyncio.run(apify_main())
        return 0
    inp_path = pathlib.Path(args.local_input)
    actor_input = json.loads(inp_path.read_text(encoding="utf-8"))
    if args.today:
        ref = dt.datetime.combine(dt.date.fromisoformat(args.today), dt.time(12, 0, tzinfo=dt.timezone.utc))
    else:
        ref = dt.datetime.now(dt.timezone.utc)
    out_dir = pathlib.Path(args.out_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)
    output = asyncio.run(run_audit(actor_input, now=ref))
    (out_dir / "dataset.json").write_text(json.dumps(output["datasetItems"], indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "AUDIT_SUMMARY.json").write_text(json.dumps(output["summary"], indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "DOMAIN_AUDIT.csv").write_text(output["domainsCsv"], encoding="utf-8")
    (out_dir / "ISSUES_DETAIL.csv").write_text(output["issuesCsv"], encoding="utf-8")
    (out_dir / "AUDIT_REPORT.txt").write_text(output["textReport"], encoding="utf-8")
    (out_dir / "AUDIT_REPORT.html").write_text(output["htmlReport"], encoding="utf-8")
    cnt = output["summary"]["counts"]
    print(
        f"DONE targets={cnt['totalTargets']} audited={cnt['audited']} "
        f"avgScore={cnt['avgComplianceScore']} issues={cnt['totalIssues']} status={cnt['byStatus']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_entry())

"""Deterministic DACH compliance checks on fetched HTML + headers (stdlib html.parser).

Checks per URL:
  1. BFSG / WCAG 2.2 AA quick-check: <html lang>, <title>, <h1>, img alt,
     empty buttons/links, form labels, viewport zoom lock.
  2. German § 5 DDG Impressum + Datenschutz + Barrierefreiheit link presence.
  3. HTTP security headers: HTTPS, HSTS, CSP, X-Content-Type-Options,
     X-Frame-Options / frame-ancestors, Referrer-Policy.

Each issue is a dict: {code, severity (CRITICAL|HIGH|MEDIUM|LOW), category,
message, remediation}. complianceScore 0-100 = 100 minus weighted deductions
(capped per category), floored at 0. bfsgRisk: HIGH if score < 60 or any
CRITICAL, MEDIUM if score < 85, else LOW. Clean page with all headers and
legal links must score >= 90 (asserted in tests).
"""

from __future__ import annotations

import re
import urllib.parse
from html.parser import HTMLParser
from typing import Any

# severity -> points deducted per occurrence (category caps applied after)
WEIGHTS = {"CRITICAL": 15, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
CATEGORY_CAPS = {"BFGS_WCAG": 45, "LEGAL_DDG": 30, "SECURITY_HEADERS": 30, "TRANSPORT": 15}

LEGAL_LINK_PATTERNS = {
    "impressum": re.compile(r"impressum", re.I),
    "datenschutz": re.compile(r"datenschutz|privacy", re.I),
    "barrierefreiheit": re.compile(r"barrierefreiheit|accessibility|erklaerung-zur-barrierefreiheit", re.I),
}


def _issue(code: str, severity: str, category: str, message: str, remediation: str) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "category": category,
        "message": message,
        "remediation": remediation,
    }


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: str | None = None
        self.title_parts: list[str] = []
        self.in_title = False
        self.h1_count = 0
        self.img_total = 0
        self.img_missing_alt = 0
        self.img_empty_alt = 0
        self.buttons_total = 0
        self.buttons_empty = 0
        self._button_text: list[str] = []
        self._in_button = False
        self._button_aria = ""
        self.links: list[dict[str, str]] = []
        self._link_href = ""
        self._link_text: list[str] = []
        self._in_link = False
        self.inputs_total = 0
        self.inputs_without_label = 0
        self._label_fors: set[str] = set()
        self._input_ids_pending: list[tuple[str, str]] = []  # (id, type)
        self.viewport_content = ""
        self.form_label_wrapped = 0

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = {k.lower(): (v or "") for k, v in attrs_list}
        t = tag.lower()
        if t == "html":
            self.html_lang = attrs.get("lang", "").strip() or None
        elif t == "title":
            self.in_title = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "img":
            self.img_total += 1
            if "alt" not in attrs:
                self.img_missing_alt += 1
            elif not attrs.get("alt", "").strip():
                self.img_empty_alt += 1
        elif t == "button":
            self.buttons_total += 1
            self._in_button = True
            self._button_text = []
            self._button_aria = (attrs.get("aria-label", "") or "").strip()
        elif t == "a":
            self._in_link = True
            self._link_href = attrs.get("href", "") or ""
            self._link_text = []
            self.links.append({"href": self._link_href, "text": "", "aria": (attrs.get("aria-label", "") or "").strip()})
            self._cur_link_idx = len(self.links) - 1
        elif t == "label":
            if attrs.get("for"):
                self._label_fors.add(attrs["for"].strip())
        elif t == "input":
            itype = (attrs.get("type", "text") or "text").lower()
            if itype not in ("hidden", "submit", "button", "image", "reset"):
                self.inputs_total += 1
                iid = (attrs.get("id", "") or "").strip()
                has_aria = bool((attrs.get("aria-label", "") or "").strip() or (attrs.get("aria-labelledby", "") or "").strip())
                self._input_ids_pending.append((iid, "aria" if has_aria else ""))
        elif t == "textarea":
            self.inputs_total += 1
            iid = (attrs.get("id", "") or "").strip()
            has_aria = bool((attrs.get("aria-label", "") or "").strip() or (attrs.get("aria-labelledby", "") or "").strip())
            self._input_ids_pending.append((iid, "aria" if has_aria else ""))
        elif t == "select":
            self.inputs_total += 1
            iid = (attrs.get("id", "") or "").strip()
            has_aria = bool((attrs.get("aria-label", "") or "").strip() or (attrs.get("aria-labelledby", "") or "").strip())
            self._input_ids_pending.append((iid, "aria" if has_aria else ""))
        elif t == "meta":
            if (attrs.get("name", "") or "").lower() == "viewport":
                self.viewport_content = attrs.get("content", "") or ""

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "button" and self._in_button:
            text = "".join(self._button_text).strip()
            if not text and not self._button_aria:
                self.buttons_empty += 1
            self._in_button = False
        elif t == "a" and self._in_link:
            if hasattr(self, "_cur_link_idx") and 0 <= self._cur_link_idx < len(self.links):
                self.links[self._cur_link_idx]["text"] = "".join(self._link_text).strip()
            self._in_link = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self._in_button:
            self._button_text.append(data)
        if self._in_link:
            self._link_text.append(data)

    def finish_labels(self) -> int:
        """Count inputs lacking both aria-label and a matching <label for=id>."""
        missing = 0
        for iid, marker in self._input_ids_pending:
            if marker == "aria":
                continue
            if iid and iid in self._label_fors:
                continue
            missing += 1
        return missing


def parse_page(html_text: str) -> _PageParser:
    p = _PageParser()
    p._cur_link_idx = -1  # type: ignore[attr-defined]
    p.feed(html_text or "")
    p.close()
    return p


def _header(headers: dict[str, str], name: str) -> str:
    if not headers:
        return ""
    for k, v in headers.items():
        if k.lower() == name.lower():
            return str(v or "")
    return ""


def audit_html_and_headers(
    html_text: str,
    headers: dict[str, str] | None,
    *,
    final_url: str = "",
    requested_url: str = "",
) -> dict[str, Any]:
    """Run all deterministic checks. Returns checks detail + issues + score + risk."""
    headers = headers or {}
    issues: list[dict[str, Any]] = []
    p = parse_page(html_text)
    title_text = "".join(p.title_parts).strip()

    # -- Transport --
    final_scheme = ""
    if final_url:
        try:
            final_scheme = urllib.parse.urlsplit(final_url).scheme.lower()
        except ValueError:
            final_scheme = ""
    if requested_url and final_url and requested_url != final_url:
        pass  # redirect followed; HTTPS enforced by fetcher, still note downgrade below
    if final_url and final_scheme == "http":
        issues.append(_issue("HTTP_NOT_HTTPS", "CRITICAL", "TRANSPORT",
                             "Final URL uses http:// instead of https://.",
                             "Redirect all http:// traffic to https:// and enable HSTS."))
    elif not final_url:
        issues.append(_issue("FINAL_URL_MISSING", "LOW", "TRANSPORT",
                             "Final URL not recorded by fetcher.",
                             "n/a - fetcher internal; check fetcher logs."))

    # -- BFSG / WCAG --
    cat = "BFGS_WCAG"
    if not p.html_lang:
        issues.append(_issue("MISSING_HTML_LANG", "HIGH", cat,
                             "Missing lang attribute on <html>.",
                             "Set <html lang=\"de\"> (or the page language) - WCAG 3.1.1."))
    if not title_text:
        issues.append(_issue("MISSING_TITLE", "HIGH", cat,
                             "Missing or empty <title>.",
                             "Add a unique descriptive <title> per page - WCAG 2.4.2."))
    if p.h1_count == 0:
        issues.append(_issue("MISSING_H1", "MEDIUM", cat,
                             "No <h1> heading found.",
                             "Add exactly one descriptive <h1> per page - WCAG 1.3.1/2.4.6."))
    elif p.h1_count > 1:
        issues.append(_issue("MULTIPLE_H1", "LOW", cat,
                             f"{p.h1_count} <h1> elements found.",
                             "Prefer one <h1> per page; demote others to <h2>."))
    if p.img_missing_alt:
        issues.append(_issue("IMG_MISSING_ALT", "HIGH", cat,
                             f"{p.img_missing_alt} of {p.img_total} <img> without alt attribute.",
                             "Add alt text (or alt=\"\" only for purely decorative images) - WCAG 1.1.1."))
    if p.buttons_empty:
        issues.append(_issue("EMPTY_BUTTON", "HIGH", cat,
                             f"{p.buttons_empty} button(s) without accessible name (no text, no aria-label).",
                             "Give every button visible text or aria-label - WCAG 4.1.2/2.5.3."))
    empty_links = [l for l in p.links if not l["text"].strip() and not l.get("aria", "").strip()]
    # icon-only links with an <img alt> inside are not counted here (parser has no img-in-link tracking);
    # empty href="#" placeholders with text are still links with names.
    if empty_links:
        issues.append(_issue("EMPTY_LINK", "HIGH", cat,
                             f"{len(empty_links)} link(s) without accessible name.",
                             "Give every link visible text or aria-label - WCAG 4.1.2/2.4.4."))
    unlabeled = p.finish_labels()
    if unlabeled:
        issues.append(_issue("FORM_INPUT_WITHOUT_LABEL", "HIGH", cat,
                             f"{unlabeled} form field(s) without <label for> or aria-label.",
                             "Associate a <label for=\"id\"> with every input - WCAG 1.3.1/3.3.2/4.1.2."))
    vp = (p.viewport_content or "").lower().replace(" ", "")
    if "user-scalable=no" in vp or re.search(r"maximum-scale=1(?:\.0)?(?:,|$)", vp):
        issues.append(_issue("VIEWPORT_ZOOM_LOCK", "HIGH", cat,
                             "Viewport disables zoom (user-scalable=no / maximum-scale=1).",
                             "Remove zoom locks from the viewport meta - WCAG 1.4.4."))
    if not p.viewport_content:
        issues.append(_issue("MISSING_VIEWPORT", "LOW", cat,
                             "Missing viewport meta tag.",
                             "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">."))

    # -- Legal (§ 5 DDG) --
    lcat = "LEGAL_DDG"
    link_blob = " ".join(f"{l.get('href','')} {l.get('text','')}" for l in p.links)
    legal_found: dict[str, bool] = {}
    for key, pat in LEGAL_LINK_PATTERNS.items():
        found = bool(pat.search(link_blob))
        legal_found[key] = found
    if not legal_found["impressum"]:
        issues.append(_issue("MISSING_IMPRESSUM_LINK", "CRITICAL", lcat,
                             "No Impressum link found (§ 5 DDG).",
                             "Link the Impressum (with provider identity per § 5 DDG) in header/footer."))
    if not legal_found["datenschutz"]:
        issues.append(_issue("MISSING_DATENSCHUTZ_LINK", "HIGH", lcat,
                             "No Datenschutz/privacy link found.",
                             "Link the privacy statement (Datenschutzerklaerung) in header/footer."))
    if not legal_found["barrierefreiheit"]:
        issues.append(_issue("MISSING_ACCESSIBILITY_STATEMENT_LINK", "MEDIUM", lcat,
                             "No accessibility statement (Barrierefreiheit) link found.",
                             "Publish a BFSG accessibility statement and link it in header/footer."))

    # -- Security headers --
    scat = "SECURITY_HEADERS"
    hsts = _header(headers, "Strict-Transport-Security")
    csp = _header(headers, "Content-Security-Policy")
    xcto = _header(headers, "X-Content-Type-Options")
    xfo = _header(headers, "X-Frame-Options")
    referrer = _header(headers, "Referrer-Policy")
    has_frame_ancestors = bool(re.search(r"frame-ancestors", csp, re.I))
    if not hsts.strip():
        issues.append(_issue("MISSING_HSTS", "HIGH", scat,
                             "Missing Strict-Transport-Security header.",
                             "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."))
    if not csp.strip():
        issues.append(_issue("MISSING_CSP", "HIGH", scat,
                             "Missing Content-Security-Policy header.",
                             "Send a CSP (start with default-src 'self'; object-src 'none')."))
    if not xcto.strip():
        issues.append(_issue("MISSING_X_CONTENT_TYPE_OPTIONS", "MEDIUM", scat,
                             "Missing X-Content-Type-Options header.",
                             "Send X-Content-Type-Options: nosniff."))
    if not xfo.strip() and not has_frame_ancestors:
        issues.append(_issue("MISSING_FRAME_PROTECTION", "MEDIUM", scat,
                             "Missing X-Frame-Options and no CSP frame-ancestors.",
                             "Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors 'self'."))
    if not referrer.strip():
        issues.append(_issue("MISSING_REFERRER_POLICY", "LOW", scat,
                             "Missing Referrer-Policy header.",
                             "Send Referrer-Policy: strict-origin-when-cross-origin."))

    # -- Score --
    deductions: dict[str, int] = {}
    for it in issues:
        deductions[it["category"]] = deductions.get(it["category"], 0) + WEIGHTS[it["severity"]]
    total_deduction = 0
    for cname, pts in deductions.items():
        total_deduction += min(pts, CATEGORY_CAPS.get(cname, 45))
    score = max(0, 100 - total_deduction)
    has_critical = any(i["severity"] == "CRITICAL" for i in issues)
    if score < 60 or has_critical:
        risk = "HIGH"
    elif score < 85:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    checks = {
        "htmlLang": p.html_lang,
        "title": title_text[:200],
        "h1Count": p.h1_count,
        "imgTotal": p.img_total,
        "imgMissingAlt": p.img_missing_alt,
        "imgEmptyAlt": p.img_empty_alt,
        "buttonsTotal": p.buttons_total,
        "buttonsEmpty": p.buttons_empty,
        "linksTotal": len(p.links),
        "linksWithoutName": len(empty_links),
        "formFieldsTotal": p.inputs_total,
        "formFieldsWithoutLabel": unlabeled,
        "viewport": p.viewport_content[:200],
        "legalLinks": legal_found,
        "securityHeaders": {
            "strictTransportSecurity": bool(hsts.strip()),
            "contentSecurityPolicy": bool(csp.strip()),
            "xContentTypeOptions": bool(xcto.strip()),
            "xFrameOptions": bool(xfo.strip()),
            "frameAncestors": has_frame_ancestors,
            "referrerPolicy": bool(referrer.strip()),
        },
        "finalScheme": final_scheme or None,
    }
    return {
        "checks": checks,
        "issues": issues,
        "complianceScore": score,
        "bfsgRisk": risk,
        "deductionsByCategory": deductions,
    }

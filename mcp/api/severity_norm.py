"""Severity of a pushed finding, normalised to the five levels.

A model may write the severity of a finding in its own words: « Critical (CVSS 9.2) », « critique », « CRITICAL - RCE ».
Stored as written, such a finding read « Unrated » everywhere (dashboard, counts, score) although its CVSS said 9.2.

``normalize`` keeps the five levels as they are and otherwise, in this order:
  1. a known word or alias (English, French, German), e.g. « critique » -> critical;
  2. the first level named in the text, e.g. « Critical (CVSS 9.2) » -> critical;
  3. the CVSS v3.1 qualitative band of the reported score (>= 9 critical, >= 7 high, >= 4 medium, > 0 low; a score
     of 0 is the tool's default and rates nothing).
Nothing recognisable and no score: the value is left as it is (an unreadable label must never read as reassuring).
The agent's own word is kept in ``severity_reported`` whenever the stored value differs from it.

``repair_stored`` applies the same rule once, at API start, to findings stored by earlier versions, and recomputes the
counts of each campaign it changed.
"""
import logging
import re
from typing import Any, Dict, Optional, Tuple

LEVELS = ("critical", "high", "medium", "low", "info")

_ALIAS = {
    "critical": "critical", "crit": "critical", "critique": "critical", "kritisch": "critical",
    "high": "high", "élevé": "high", "élevée": "high", "eleve": "high", "elevee": "high", "haute": "high",
    "haut": "high", "hoch": "high",
    "medium": "medium", "med": "medium", "moderate": "medium", "moyenne": "medium", "moyen": "medium",
    "modéré": "medium", "modérée": "medium", "mittel": "medium",
    "low": "low", "faible": "low", "basse": "low", "bas": "low", "niedrig": "low",
    "info": "info", "informational": "info", "information": "info", "informative": "info", "informatif": "info",
    "none": "info",
}
_WORD = re.compile(r"[a-zà-ÿ]+")


def _band(score: Any) -> Optional[str]:
    if isinstance(score, bool):
        return None
    try:
        s = float(str(score).strip().split()[0].rstrip(",;")) if isinstance(score, str) else float(score)
    except (TypeError, ValueError, IndexError):
        return None
    if not 0 < s <= 10:           # NaN fails both comparisons; 0 is the tool's default, not a rating
        return None
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


def normalize(raw: Any, cvss_score: Any = None) -> Tuple[str, Optional[str]]:
    """(stored severity, how it was derived or None when the value was already one of the five levels)."""
    text = str(raw if raw is not None else "").strip().lower()
    if text in LEVELS:
        return text, None
    if text in _ALIAS:
        return _ALIAS[text], "alias"
    for w in _WORD.findall(text):
        if w in _ALIAS:
            return _ALIAS[w], "text"
    band = _band(cvss_score)
    if band:
        return band, "cvss"
    return text, None


def apply(finding: Dict[str, Any]) -> Optional[str]:
    """Normalise ``finding['severity']`` in place; the agent's word goes to ``severity_reported`` when it changes."""
    raw = finding.get("severity")
    sev, how = normalize(raw, finding.get("cvss_score"))
    if how and str(raw if raw is not None else "").strip() != sev:
        finding.setdefault("severity_reported", str(raw if raw is not None else "")[:60])
    finding["severity"] = sev
    return how


def repair_stored() -> int:
    """At API start: findings stored with an unrecognised severity get the normalised one; the counts of each campaign
    changed are recomputed. Returns the number of findings changed."""
    from api import json_storage as js
    from api.exec_core import stats as core_stats
    changed = 0
    with js.locked("store"):
        if not js.VULNERABILITIES_DIR.is_dir():
            return 0
        for path in sorted(js.VULNERABILITIES_DIR.glob("*.json")):
            vulns = js._read_json(path)
            if not isinstance(vulns, list):
                continue
            n = 0
            for v in vulns:
                if isinstance(v, dict) and str(v.get("severity") or "").strip().lower() not in LEVELS:
                    before = v.get("severity")
                    apply(v)
                    if v.get("severity") != before:
                        n += 1
            if not n:
                continue
            js._write_json(path, vulns)
            changed += n
            campaign = js.load_campaign(path.stem)
            if campaign:
                stats = campaign.get("stats") or {}
                stats.update(core_stats.compute_stats(vulns))
                campaign["stats"] = stats
                js.save_campaign(campaign)
    if changed:
        logging.getLogger("darkmoon.api").info("severity repair: %d finding(s) given a recognised severity", changed)
    return changed

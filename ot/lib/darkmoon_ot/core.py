"""Output contract of ot-offline: Report (observations -> ids, severity order, caps), refusal, and the
primitives every analyser uses to print untrusted bytes (_txt) and to mask a value (_mask)."""
from collections import Counter


MAX_OBSERVATIONS = 200
SEVERITIES = ("critical", "high", "medium", "low", "info")


class Refused(Exception):
    """The artefact is not of the requested kind (exit code 2)."""


class Report:
    def __init__(self, kind):
        self.kind = kind
        self.ok = True
        self.level = "unsupported"
        self.summary = {}
        self.obs = []
        self.errors = []
        self.truncated = False

    def observe(self, code, severity, title, detail, evidence=None):
        assert severity in SEVERITIES
        self.obs.append({"code": code, "severity_hint": severity, "title": title, "detail": detail,
                         "evidence": evidence if evidence is not None else {}})

    def error(self, msg):
        if len(self.errors) < 50:
            self.errors.append(msg)

    def as_dict(self):
        obs = sorted(self.obs, key=lambda o: SEVERITIES.index(o["severity_hint"]))
        truncated = self.truncated
        if len(obs) > MAX_OBSERVATIONS:
            obs, truncated = obs[:MAX_OBSERVATIONS], True
        seen = Counter()
        out = []
        for o in obs:
            seen[o["code"]] += 1
            out.append({"id": f"{self.kind}.{o['code']}.{seen[o['code']]}", "severity_hint": o["severity_hint"],
                        "title": o["title"], "detail": o["detail"], "evidence": o["evidence"]})
        return {"ok": self.ok, "kind": self.kind, "analysis_level": self.level if self.ok else "unsupported",
                "summary": self.summary, "observations": out, "errors": self.errors, "truncated": truncated}


def refusal(kind, msg):
    return {"ok": False, "kind": kind, "analysis_level": "unsupported", "summary": {}, "observations": [],
            "errors": [msg], "truncated": False}


def _txt(b, n=128):
    """Untrusted bytes / str -> short printable text."""
    if isinstance(b, (bytes, bytearray)):
        b = bytes(b[: n * 4]).decode("utf-8", "replace")
    s = "".join(ch if ch.isprintable() else "?" for ch in str(b)[:n])
    return s


def _mask(s):
    s = _txt(s, 64)
    return s if len(s) <= 2 else s[:2] + "…"


def _dict(x):
    return x if isinstance(x, dict) else {}


def _list(x):
    return x if isinstance(x, list) else ([x] if x is not None and not isinstance(x, (dict, list)) else [])


def _top(counter, n):
    return {str(k): v for k, v in counter.most_common(n)}

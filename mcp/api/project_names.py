"""Name of a project created by a campaign.

The model's proposed name is kept when it is a real name of at most MAX_PROJECT_NAME characters. A generic default
(« Darkmoon Assessment ») or an identifier-like code that carries nothing of the site is replaced by a name built from
the site. Names in any script (Cyrillic included) are kept as written.
"""
import re
from typing import Optional

MAX_PROJECT_NAME = 22
# names a model sends when it has none: the project is then named after its site
GENERIC_NAMES = frozenset({"darkmoon assessment", "pentest assessment", "security assessment", "assessment", "pentest"})


_CODE = re.compile(r"[A-Z0-9_\-]{6,40}")


def _code_like(name: str) -> bool:
    """An identifier, not a name: one block of capitals and digits with at least one digit (« X7Q2M9KD4P »)."""
    return bool(_CODE.fullmatch(name)) and any(c.isdigit() for c in name) and any(c.isalpha() for c in name)


def _names_site(name: str, host: Optional[str]) -> bool:
    """The code carries a label of the site (« CONTOSO2026 » for contoso.ua): then it is the operator's naming."""
    n = name.lower()
    labels = re.split(r"[.\-:/]", str(host or "").lower().split("://", 1)[-1])
    return any(len(lb) >= 3 and lb not in ("www", "com", "net", "org", "http", "https") and lb in n for lb in labels)


def auto_project_name(proposed: Optional[str], target_host: Optional[str]) -> str:
    """Name of a project created by the agents: the proposed name when it fits, else « Assessment <host> », else the
    host alone, else the start of the host (an address is not a typed name)."""
    p = " ".join(str(proposed or "").split())
    if p.lower().rstrip(" -—·:") in GENERIC_NAMES:   # the tool's default says nothing about the site
        p = ""
    if p and _code_like(p) and not _names_site(p, target_host):   # « X7Q2M9KD4P » for contoso.ua
        p = ""
    if p and len(p) <= MAX_PROJECT_NAME:
        return p
    host = " ".join(str(target_host or "").split())
    if host:
        # the site, as written (no scheme, path, port or leading « www. »): a name keeps its case
        bare = re.split(r"[/?#]", host.split("://", 1)[-1], maxsplit=1)[0].rsplit("@", 1)[-1]
        bare = re.sub(r"^www\.(?=[^.]+\.)", "", bare, flags=re.IGNORECASE).rstrip(".")
        host = re.sub(r":(80|443)$", "", bare) or host
        if len(host) > MAX_PROJECT_NAME and "." in host and not host.replace(".", "").isdigit():
            host = host.rsplit(".", 1)[0]        # northwind-components.test -> northwind-components
    for cand in (f"Assessment {host}" if host else "", host):
        if cand and len(cand) <= MAX_PROJECT_NAME:
            return cand
    return host[:MAX_PROJECT_NAME] if host else "Assessment"


def repair_stored_names() -> int:
    """At API start: a project an agent named with an identifier (« X7Q2M9KD4P ») is named after its site, as a new
    one would be. Only projects created by a campaign (description « Assessment on <host> ») are touched."""
    from api import json_storage as js
    renamed = 0
    with js.locked("store"):
        projects = js.load_projects()
        if not isinstance(projects, list):
            return 0
        for p in projects:
            name, desc = str(p.get("name") or ""), str(p.get("description") or "")
            if not desc.startswith("Assessment on "):
                continue
            host = desc[len("Assessment on "):].strip()
            if _code_like(name) and not _names_site(name, host):
                p["name_reported"] = name
                p["name"] = auto_project_name("", host)
                renamed += 1
        if renamed:
            js._write_json(js.PROJECTS_FILE, projects)
    return renamed

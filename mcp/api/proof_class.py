"""
Proof class of a finding, of a link between findings and of an attack path (F6), and the operator's environment class
(F8). Pure functions, stdlib only, no I/O except reading one environment variable.

Why: the server status of a finding (exploited / confirmed / unconfirmed) cannot say HOW the weakness was shown. A PLC
STOP observed in a capture the operator provided came out « Critical / Confirmed », exactly like a weakness verified on
the target. The proof class is a server field, set at push time from what the server itself knows:

- ``observed_in_artefact``      seen in an artefact provided by the operator (pcap, project file, firmware...), never
                                reproduced on a target: NEVER « confirmed » nor « exploited » (status capped);
- ``identified_live``           observed on the live target (an operation of the run reached it);
- ``confirmed_lab``             confirmed on a device of the operator's LAB / SIMULATOR (darkmoon_ot_probe, environment
                                class lab or simulator);
- ``consequence_demonstrated``  the consequence was demonstrated (status exploited, with an operation linked to the
                                finding that showed the effect).

The agent may declare the class (``proof_class``; the cards' words IDENTIFIED / SUSPECTED / CONFIRMED-LAB are
accepted); the server never raises it, it only lowers it from its own facts, computed PER FINDING (W19 M5; see
``finding_facts`` / ``qualify_finding`` for the exact rules):

- the operations of the run ledger (api/tool_provenance, the SAME ledger as execute_command) that BELONG to the
  finding: those its evidence cites (OP_REF) and those that targeted its own host. Other operations of the run never
  qualify it. No ledger (Community, no run key, provenance off): the class is the agent's declaration, labelled
  « declared », never above ``identified_live``;
- a finding whose only proof is an artefact (declared, or evidence citing ot_assess, or no operation of its own in a
  run that analysed artefacts) is ``observed_in_artefact`` and its status is capped;
- ``confirmed_lab`` needs a lab / simulator environment class and a LINKED ot_probe that answered;
- ``consequence_demonstrated`` needs the status ``exploited`` and an operation the finding CITES (OP_REF) that is
  the operation it designates (its exact request answered 2xx, or its exact service with outcome « success ») —
  AN-04 / AN-05: a cited operation of another request or host:port, or the designated request answered 2xx without
  citation, gives at most ``identified_live``; an operation only on the same host gives at most ``identified_live``
  « declared » (Y1, owner counter-audit). An ``exploited`` status without
  ``consequence_demonstrated`` is « declared », never shown as verified.

Links and paths (proof class of the relation, not of the findings): ``demonstrated`` only when the server qualified
the link on operations of the run ledger (api/edge_verifier: observed_flow / causal_necessity_demonstrated, with the
execution refs); ``observed_in_evidence`` for the server rules that read the findings' own evidence (R1 / R3);
``hypothetical`` for everything declared by the agent or inferred.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional

# ------------------------------------------------------------------------------------------------ environment (F8)
ENV_VAR = "DARKMOON_ENVIRONMENT_CLASS"
ENV_CLASSES = ("lab", "simulator", "production")
_ENV_ALIASES = {"lab": "lab", "laboratory": "lab", "labo": "lab", "simulator": "simulator", "simulateur": "simulator",
                "sim": "simulator", "production": "production", "prod": "production"}
LAB_CLASSES = frozenset({"lab", "simulator"})


def environment_class(env: Optional[Dict[str, str]] = None) -> str:
    """The class the OPERATOR declared for the assessed environment (server environment, never the model's choice).
    Unset or unreadable -> ``production`` (fail-safe: an undeclared environment is treated as production)."""
    raw = ((os.environ if env is None else env).get(ENV_VAR) or "").strip().lower()
    return _ENV_ALIASES.get(raw, "production")


# ------------------------------------------------------------------------------------------------ findings (F6)
FINDING_CLASSES = ("observed_in_artefact", "identified_live", "confirmed_lab", "consequence_demonstrated")
FINDING_RANK = {c: i for i, c in enumerate(FINDING_CLASSES)}
FINDING_LABELS = {
    "observed_in_artefact": "Observed in a provided artefact (not reproduced on a target)",
    "identified_live": "Identified on the live target",
    "confirmed_lab": "Confirmed on the operator's lab / simulator",
    "consequence_demonstrated": "Consequence demonstrated",
}
# AN-24: « on the live target » is said only when the server saw an operation of the run linked to the finding
# (basis ledger). The agent's word alone (a keyless run, Community, an offline firmware analysis) says « Identified »
IDENTIFIED_DECLARED_LABEL = "Identified"
_ALIASES = {
    "observed_in_artefact": "observed_in_artefact", "observed_in_artifact": "observed_in_artefact",
    "artefact": "observed_in_artefact", "artifact": "observed_in_artefact", "suspected": "observed_in_artefact",
    "identified_live": "identified_live", "identified": "identified_live", "live": "identified_live",
    "confirmed_lab": "confirmed_lab", "lab": "confirmed_lab",
    "consequence_demonstrated": "consequence_demonstrated", "demonstrated": "consequence_demonstrated",
}
CAPPED_STATUSES = frozenset({"exploited", "confirmed"})
# the run-ledger tool names of the typed tools (line field ``tl``); a line without it is an execute_command (or an
# exchange its capture recorded)
ARTEFACT_TOOLS = frozenset({"ot_assess"})
LAB_TOOLS = frozenset({"ot_probe"})


def normalise(value: Any) -> Optional[str]:
    """The proof class named by ``value`` (canonical name or one of the cards' words), else None."""
    if not isinstance(value, str):
        return None
    key = re.sub(r"[\s\-]+", "_", value.strip().lower())
    return _ALIASES.get(key)


_OP_REF_RE = re.compile(r"\bop_[0-9a-f]{16}\b")
_ARTEFACT_EVIDENCE_RE = re.compile(r"\b(?:darkmoon_)?ot_assess\b|\bot-offline\b", re.I)


def cited_op_refs(evidence_text: str) -> List[str]:
    """The OP_REFs (execute_command / typed-tool operation refs) a finding's evidence cites."""
    return sorted(set(_OP_REF_RE.findall(evidence_text or "")))


def cites_artefact(evidence_text: str) -> bool:
    """True when the finding's evidence names an offline artefact analysis (darkmoon_ot_assess / ot-offline)."""
    return bool(_ARTEFACT_EVIDENCE_RE.search(evidence_text or ""))


def _line_success(ln: Dict[str, Any]) -> bool:
    """The operation showed its effect: a 2xx HTTP fact, else the ledger's closed outcome « success »."""
    for e in ln.get("e") or []:
        if _fact_ok(e):
            return True
    return ln.get("oc") == "success"


def _fact_ok(e: Any) -> bool:
    return isinstance(e, list) and len(e) == 6 and e[5] == "ok" and isinstance(e[3], int) and 200 <= e[3] < 300


def _is_fact(e: Any) -> bool:
    return isinstance(e, list) and len(e) == 6


def _cited_effect(ln: Dict[str, Any], req_facts: List[Any], has_requests: bool, service_hit: bool) -> bool:
    """AN-04 / AN-05: a CITED operation shows THE effect of the finding only when it is the operation the finding is
    about — the exact request the finding designates, answered 2xx; or, for an operation that is not a single HTTP
    fetch (exploit tool, ssh, sqlmap...), the exact service (host:port) the finding designates with a closed outcome
    « success ». A cited operation of another request (home page), of another host:port, or on a finding that
    designates neither a request nor a service, shows nothing (a citation is a syntactic link, never a proof)."""
    if req_facts:
        return any(_fact_ok(e) for e in req_facts)
    if has_requests and any(_is_fact(e) for e in ln.get("e") or []):
        return False                       # an HTTP fetch of ANOTHER request than the one the finding designates
    return service_hit and _line_success(ln)


def _on_designated_service(ln: Dict[str, Any], req_facts: List[Any], req_svcs: Dict[Any, Any]) -> List[Any]:
    """R2-02: among the HTTP facts of an operation that are a request the finding designates (same host, same path),
    those that are on the SERVICE (host:port) that request was designated on. A fact is dropped only when the ledger
    knows the ports of the operation (``k``) and none is a port the request was designated on."""
    ports = {str(k) for k in ln.get("k") or []}
    if not ports:
        return req_facts
    return [e for e in req_facts
            if req_svcs.get((str(e[0]), str(e[2]))) is None or ports & req_svcs[(str(e[0]), str(e[2]))]]


_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _is_the_designated_request(ln: Dict[str, Any], e: List[Any], methods: Any, content: Any, has_content: Any) -> bool:
    """R2-02 (iteration 3, prudent qualification): a cited operation on the host, port and path a finding designates,
    answered 2xx, is a successful operation. It shows the finding's EFFECT only when what the ledger RECORDED ties it
    to what the finding DOCUMENTS of its request:
    - its values: EVERY input value the finding documents (the query of its endpoint / evidence command / raw
      request, the body of its raw request, the data arguments of its evidence command) is among the recorded inputs
      (``i``) of the operation — a parameter name in common is not enough; or
    - a write: the finding's raw request states a write method and has no content at all (no query, no body), and
      the operation was recorded with that method — method, host, port and path are then the whole request.
    Everything else is not established and stays the agent's declaration: a request the finding documents nothing of
    (the server cannot tell a plain fetch, a benign value or a client option from a payload: the ledger keeps one flat
    list of input fingerprints), content the ledger did not record (values under 6 characters, a cut list), a read
    for a stated write (the recorded « GET » of ``wget --post-data`` / ``curl -T`` is a text inference), a write of
    another method than the stated one. Never raises a class; the link of the operation to the finding is unchanged."""
    method = str(e[1] or "").upper()
    if methods and method not in methods:
        return False                       # P-02: a read (or another write) is not the method the finding states
    if content:
        return content <= {str(x) for x in ln.get("i") or []}
    return not has_content and method not in _READ_METHODS and method in methods


def finding_facts(lines: Iterable[Dict[str, Any]], host_fps: Iterable[str],
                  cited_ex: Iterable[str] = (), requests: Iterable[Any] = (),
                  services: Iterable[str] = (), host_is_name: bool = False) -> Optional[Dict[str, int]]:
    """PER FINDING (W19 M5): the run-ledger operations that BELONG to one finding — an operation its evidence cites
    (OP_REF -> server execution id) or an operation whose input targeted the finding's own host (fingerprints of the
    same run salt). ``live``: such operations that ran (execute_command, ado_audit, an ot_probe that answered);
    ``run_artefact``: offline artefact analyses (ot_assess) anywhere in the run. None when the run recorded nothing
    (an empty ledger proves nothing either way).

    Y1 (owner counter-audit): among them, the operations LINKED to the finding — the only ones a server-verified class
    may rest on. Linked: cited by OP_REF; or explicitly designated by the finding: the exact request (``requests``:
    ``(host_fp, path_fp)`` of its endpoint URL / evidence commands / raw request, compared with the HTTP facts of the
    operation) or the exact service (``services``: fingerprints of ``host|port`` of its endpoint / node, compared with
    the operation's port keys). ``linked``: linked operations that ran; ``linked_lab_probe``: linked ot_probes that
    answered; ``linked_success``: CITED operations that showed THE effect of the finding (``_cited_effect``: the
    designated request answered 2xx, or the designated service with outcome « success » for an operation that is not
    an HTTP fetch). A designated request answered 2xx that the finding does not cite links it (``identified_live``)
    but never demonstrates a consequence: the server cannot see whether it carried a payload (AN-05). An operation
    only on the same host is never linked. ``unmatched_name`` (only when set, AN-26): the finding names its host only by a NAME
    (``host_is_name``, from ``_proof_of``) that no operation matched, while the run DID operate live — the ledger
    cannot tell whether the finding came from those operations or from an artefact.

    R2-02: a designated request may carry the service it was designated ON — ``(host_fp, path_fp, service_fps)``, the
    ``host|port`` fingerprints of the URL / command / Host header that names it (a request named without a port:
    ``services``). A cited operation on the same host and path but on ANOTHER port is another service: it still links
    the finding (as before) but shows no effect. Compared only when both sides are known (the operation's port keys
    ``k``, the request's service).
    R2-02 (iteration 3): a designated request also carries what the finding DOCUMENTS of it —
    ``(host_fp, path_fp, service_fps, methods, content_fps, has_content)``: the methods it states, the fingerprints
    of the input values of the query / body / data it documents, and whether it documents any content at all. A cited
    operation shows the effect only when a recorded value ties it to that (``_is_the_designated_request``); a request
    designated without it (a pair, a triple) documents nothing: linked, never demonstrated. The link is unchanged."""
    hosts, cited = {str(h) for h in host_fps or [] if h}, {str(x) for x in cited_ex or [] if x}
    svcs = {str(x) for x in services or [] if x}
    reqs, req_svcs = set(), {}
    req_said: Dict[Any, List[Any]] = {}        # key -> [stated methods, documented content fps, documents content]
    for r in requests or []:
        if not isinstance(r, (list, tuple)) or not 2 <= len(r) <= 6:
            continue
        key = (str(r[0]), str(r[1]))
        reqs.add(key)
        said = req_said.setdefault(key, [set(), set(), False])
        said[0].update(str(x).upper() for x in (r[3] if len(r) > 3 else None) or () if x)
        said[1].update(str(x) for x in (r[4] if len(r) > 4 else None) or () if x)
        said[2] = said[2] or bool(r[5] if len(r) > 5 else False) or bool(said[1])
        own = r[2] if len(r) >= 3 else ()
        own = {str(x) for x in ([own] if isinstance(own, str) else own or ()) if x}
        known = own or svcs                    # named without a port: the service of the finding, when it has one
        if not known or req_svcs.get(key, known) is None:
            req_svcs[key] = None               # one of its designations has no known service: nothing to compare
        else:
            req_svcs.setdefault(key, set()).update(known)
    live = artefact = n = linked = l_lab = l_success = run_live = 0
    for ln in lines or []:
        if not isinstance(ln, dict) or ln.get("x") is False:
            continue
        n += 1
        tool = ln.get("tl")
        if tool in ARTEFACT_TOOLS:
            artefact += 1
            continue
        if tool not in LAB_TOOLS or ln.get("tk") == 1:
            run_live += 1
        is_cited = ln.get("ex") is not None and str(ln.get("ex")) in cited
        req_facts = [e for e in ln.get("e") or [] if _is_fact(e) and (str(e[0]), str(e[2])) in reqs]
        service_hit = bool(svcs & {str(k) for k in ln.get("k") or []})
        is_linked = is_cited or bool(req_facts) or service_hit
        mine = is_linked or bool(hosts & set(ln.get("h") or []))
        if not mine:
            continue
        if tool in LAB_TOOLS:
            if ln.get("tk") != 1:
                continue
            l_lab += int(is_linked)
        live += 1
        linked += int(is_linked)
        if is_cited and _cited_effect(ln, [e for e in _on_designated_service(ln, req_facts, req_svcs)
                                           if _is_the_designated_request(ln, e, *req_said[(str(e[0]), str(e[2]))])],
                                      bool(reqs), service_hit):
            l_success += 1
    if not n:
        return None
    out = {"live": live, "run_artefact": artefact,
           "linked": linked, "linked_lab_probe": l_lab, "linked_success": l_success}
    if host_is_name and run_live and not live:
        out["unmatched_name"] = 1
    return out


def qualify_finding(declared: Any, status: Any, facts: Optional[Dict[str, int]], env_class: str,
                    artefact_cited: bool = False) -> Dict[str, Any]:
    """Server proof class of ONE finding (W19 M5: per finding, never per run). ``facts``: ``finding_facts`` of this
    finding, or None when no run ledger exists (Community, no run key, provenance off). Returns ``proof_class``,
    ``proof_basis`` (``ledger``: rests on operations of the ledger LINKED to the finding | ``declared``: the agent's
    word, never shown as verified), ``proof_class_declared``, ``reasons`` (closed codes of every lowering),
    ``status`` (capped to ``unconfirmed`` for an artefact observation) and ``environment_class``.

    Rules, by code:
    - declared ``observed_in_artefact`` (or SUSPECTED), or evidence citing only an artefact analysis with no live
      operation of its own -> ``observed_in_artefact``, status capped;
    - with a ledger: no operation of its own -> ``observed_in_artefact`` when the run analysed artefacts (the case of
      a capture finding in a run whose recon was live) — unless the run also operated live and the finding names its
      host by a name the ledger cannot match (AN-26) —, else at most ``identified_live`` « declared »;
      operations of its own but none LINKED (same host only) -> at most ``identified_live`` « declared » (Y1);
      ``confirmed_lab`` needs a LINKED ot_probe that answered, in a lab / simulator environment;
      ``consequence_demonstrated`` needs status exploited and a CITED operation that showed the finding's effect
      (``linked_success``, Y1 / AN-04 / AN-05);
    - without a ledger: never above ``identified_live`` « declared »;
    - an ``exploited`` status without ``consequence_demonstrated`` is « declared » (never shown as verified, Y1).
    Deterministic, never raises."""
    st = str(status or "").strip().lower()
    d = normalise(declared)
    reasons: List[str] = []
    if declared not in (None, "") and d is None:
        reasons.append("unknown_declared_class")
    cls = d or ("consequence_demonstrated" if st == "exploited" else "identified_live")
    basis = "declared"
    if cls == "consequence_demonstrated" and st != "exploited":
        cls = "identified_live"
        reasons.append("status_not_exploited")
    live = bool(facts and facts.get("live"))
    if cls != "observed_in_artefact":
        if artefact_cited and not live:
            cls = "observed_in_artefact"
            reasons.append("artefact_analysis_only")
        elif facts is None:
            if cls in ("confirmed_lab", "consequence_demonstrated"):
                cls = "identified_live"
                reasons.append("not_verifiable_without_ledger")
        elif not live:
            # AN-26: in a run that ALSO operated live, a finding named by a host NAME the ledger cannot match is not
            # shown as an artefact observation (unknown, not « observed in a provided artefact »)
            if facts.get("run_artefact") and not facts.get("unmatched_name"):
                cls = "observed_in_artefact"
                reasons.append("no_operation_on_its_target")
            elif cls in ("confirmed_lab", "consequence_demonstrated"):
                cls = "identified_live"
                reasons.append("no_operation_on_its_target")
        elif not facts.get("linked"):
            # Y1: operations on its host only, none cited nor designated by the finding: nothing specific to it
            if cls in ("confirmed_lab", "consequence_demonstrated"):
                cls = "identified_live"
                reasons.append("no_operation_linked_to_the_finding")
        else:
            basis = "ledger"
            if cls == "confirmed_lab":
                if env_class not in LAB_CLASSES:
                    cls = "identified_live"
                    reasons.append("environment_not_lab")
                elif not facts.get("linked_lab_probe"):
                    cls = "identified_live"
                    reasons.append("no_lab_probe_on_its_target")
            if cls == "consequence_demonstrated" and not facts.get("linked_success"):
                cls = "identified_live"
                reasons.append("no_operation_showing_the_effect")
    if cls == "observed_in_artefact":
        # a lowering the server made from its own ledger (the run's artefact analyses), else the agent's word (E-06:
        # operations linked to it do not make an artefact observation « verified by the server »)
        basis = "ledger" if facts is not None and facts.get("run_artefact") else "declared"
    out_status = st
    if cls == "observed_in_artefact" and st in CAPPED_STATUSES:
        out_status = "unconfirmed"
        reasons.append("artefact_observation_never_confirmed")
    if out_status == "exploited" and cls != "consequence_demonstrated":
        basis = "declared"        # Y1: an exploitation the server did not see is never shown as verified
    return {"proof_class": cls, "proof_basis": basis, "proof_class_declared": d, "reasons": reasons,
            "status": out_status, "environment_class": env_class}


def finding_label(v: Dict[str, Any]) -> Optional[str]:
    """Report text of a stored finding's proof class (None for a finding stored before the field existed)."""
    cls = v.get("proof_class") if isinstance(v, dict) else None
    if cls not in FINDING_LABELS:
        return None
    text = FINDING_LABELS[cls]
    if v.get("proof_basis") == "declared":
        if cls == "identified_live":
            text = IDENTIFIED_DECLARED_LABEL
        text += " · declared by the agent, not verified by the server"
    env = v.get("environment_class")
    if env in ENV_CLASSES:
        text += f" · environment: {env}"
    return text


# ------------------------------------------------------------------------------------------------ links and paths
LINK_CLASSES = ("hypothetical", "observed_in_evidence", "demonstrated")
LINK_RANK = {c: i for i, c in enumerate(LINK_CLASSES)}
_LEDGER_LEVELS = frozenset({"observed_flow", "causal_necessity_demonstrated"})
_EVIDENCE_LEVELS = frozenset({"observed"})


def link_class(level: Any, executions: Any = None) -> str:
    """Proof class of one link. ``demonstrated`` needs a ledger-qualified level AND the ledger executions it rests on."""
    if level in _LEDGER_LEVELS and isinstance(executions, (list, tuple)) and any(executions):
        return "demonstrated"
    if level in _LEDGER_LEVELS or level in _EVIDENCE_LEVELS:
        # a ledger level without its execution refs is not shown as demonstrated (never a claim without its refs)
        return "observed_in_evidence"
    return "hypothetical"


def path_class(step_classes: Iterable[str], provenance: Any = None, hypothesis: bool = False) -> str:
    """The WEAKEST link of a path. A path the server marks as a hypothesis, or without any qualified link, is
    hypothetical unless it rests on server observations only."""
    classes = [c for c in step_classes if c in LINK_RANK]
    if hypothesis or provenance in ("inferred", "agent-declared", "declared"):
        return "hypothetical"
    if not classes:
        return "observed_in_evidence" if provenance in ("observed", "derived") else "hypothetical"
    return min(classes, key=LINK_RANK.__getitem__)

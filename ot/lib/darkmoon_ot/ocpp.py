"""OCPP-J frames (shared by ocpp-log and pcap OCPP over WebSocket): actions by direction, security
profile, credentials by length only, remote actuation, firmware / log URLs by scheme and host."""
import json
import re
from collections import Counter

from .core import _dict, _list, _top, _txt, Refused


# ════════════════════════════════════════════════ OCPP-J (shared: ocpp-log + pcap) ════════════════════════════
# OCPP-J frames are JSON arrays: [2, id, action, payload] (CALL), [3, id, payload] (CALLRESULT),
# [4, id, errorCode, errorDescription, details] (CALLERROR). Direction is inferred from the action (who may initiate
# it per OCPP 1.6 / 2.0.1), never from the log format. Identifiers, keys, passwords and tokens are never printed.
OCPP_CP_ACTIONS = frozenset((
    "Authorize", "BootNotification", "DataTransfer", "DiagnosticsStatusNotification", "FirmwareStatusNotification",
    "Heartbeat", "MeterValues", "StartTransaction", "StatusNotification", "StopTransaction",
    "LogStatusNotification", "SecurityEventNotification", "SignCertificate", "SignedFirmwareStatusNotification",
    "ClearedChargingLimit", "Get15118EVCertificate", "GetCertificateStatus", "NotifyChargingLimit",
    "NotifyCustomerInformation", "NotifyDisplayMessages", "NotifyEVChargingNeeds", "NotifyEVChargingSchedule",
    "NotifyEvent", "NotifyMonitoringReport", "NotifyReport", "PublishFirmwareStatusNotification",
    "ReportChargingProfiles", "ReservationStatusUpdate", "TransactionEvent"))
OCPP_CSMS_ACTIONS = frozenset((
    "CancelReservation", "ChangeAvailability", "ChangeConfiguration", "ClearCache", "ClearChargingProfile",
    "GetCompositeSchedule", "GetConfiguration", "GetDiagnostics", "GetLocalListVersion", "RemoteStartTransaction",
    "RemoteStopTransaction", "ReserveNow", "Reset", "SendLocalList", "SetChargingProfile", "TriggerMessage",
    "UnlockConnector", "UpdateFirmware", "CertificateSigned", "DeleteCertificate", "ExtendedTriggerMessage",
    "GetInstalledCertificateIds", "GetLog", "InstallCertificate", "SignedUpdateFirmware", "ClearDisplayMessage",
    "ClearVariableMonitoring", "CostUpdated", "CustomerInformation", "GetBaseReport", "GetChargingProfiles",
    "GetDisplayMessages", "GetMonitoringReport", "GetReport", "GetTransactionStatus", "GetVariables",
    "PublishFirmware", "RequestStartTransaction", "RequestStopTransaction", "SetDisplayMessage",
    "SetMonitoringBase", "SetMonitoringLevel", "SetNetworkProfile", "SetVariableMonitoring", "SetVariables",
    "UnpublishFirmware", "UpdateDynamicSchedule", "UsePriorityCharging", "AFRRSignal", "NotifyAllowedEnergyTransfer",
    "ClearTariffs", "SetDefaultTariff", "GetTariffs", "ChangeTransactionTariff"))
OCPP_V201_ONLY = frozenset(("TransactionEvent", "NotifyReport", "SetVariables", "GetVariables", "RequestStartTransaction",
                            "RequestStopTransaction", "SetNetworkProfile", "GetBaseReport", "NotifyEvent"))
OCPP_V16_ONLY = frozenset(("StartTransaction", "StopTransaction", "ChangeConfiguration", "GetConfiguration",
                           "RemoteStartTransaction", "RemoteStopTransaction", "GetDiagnostics",
                           "DiagnosticsStatusNotification"))
# actions that drive the charging station (actuation / reconfiguration) when sent by the CSMS
OCPP_ACTUATION = {"RemoteStartTransaction": "medium", "RemoteStopTransaction": "medium",
                  "RequestStartTransaction": "medium", "RequestStopTransaction": "medium", "Reset": "high",
                  "UnlockConnector": "high", "ChangeAvailability": "medium", "SetChargingProfile": "medium",
                  "ClearChargingProfile": "medium", "UpdateFirmware": "high", "SignedUpdateFirmware": "medium",
                  "PublishFirmware": "medium", "ChangeConfiguration": "high", "SetVariables": "high",
                  "SetNetworkProfile": "high", "SendLocalList": "medium", "ClearCache": "low",
                  "InstallCertificate": "high", "DeleteCertificate": "high", "CertificateSigned": "medium",
                  "TriggerMessage": "low", "ExtendedTriggerMessage": "low", "ReserveNow": "low",
                  "UpdateDynamicSchedule": "medium", "AFRRSignal": "medium"}
_OCPP_SECRET_NAME = re.compile(r"(?i)key|pass|secret|token|pwd|pin|cred|auth|cert|private")
_OCPP_ID_FIELDS = ("idTag", "idToken", "parentIdTag", "groupIdToken")
_OCPP_FRAME = re.compile(r"\[\s*([234])\s*,\s*\"")
_OCPP_SUBPROTO = re.compile(r"(?i)\bocpp(1\.2|1\.5|1\.6|2\.0\.1|2\.0|2\.1)\b")
OCPP_MAX_MESSAGES = 1_000_000
OCPP_MAX_LINES = 1_000_000            # non-blank lines read (CPU budget of the sandbox)
_NONBLANK_LINE = re.compile(r"[^\r\n]+")


def _url_facts(url):
    """scheme://host[:port] only: user-info, path and query are dropped (they may carry credentials)."""
    u = _txt(url, 300)
    scheme, sep, rest = u.partition("://")
    if not sep:
        return {"scheme": None, "host": None, "userinfo_present": False}
    auth = rest.split("/", 1)[0].split("?", 1)[0]
    userinfo = "@" in auth
    host = auth.rsplit("@", 1)[-1][:120]
    return {"scheme": scheme.lower()[:10], "host": host, "userinfo_present": userinfo}


class OcppStats:
    def __init__(self):
        self.messages = 0
        self.calls = Counter()            # (direction, action)
        self.results = Counter()          # (action, status)
        self.errors = Counter()           # errorCode
        self.pending = {}                 # message id -> action (bounded)
        self.versions = Counter()
        self.security_profiles = Counter()
        self.secret_settings = Counter()  # (action, key name, value length)
        self.config_keys = Counter()
        self.id_tokens = 0
        self.id_token_lengths = Counter()
        self.firmware_urls = []
        self.log_urls = []
        self.identities = []
        self.vendor_ids = Counter()
        self.unpaired_results = 0
        self.malformed = 0
        self.security_events = Counter()

    # ── parsing
    def frame(self, value):
        if not isinstance(value, list) or len(value) < 3 or value[0] not in (2, 3, 4) or isinstance(value[0], bool):
            self.malformed += 1
            return False
        if self.messages >= OCPP_MAX_MESSAGES:
            return False
        self.messages += 1
        mid = _txt(value[1], 64) if isinstance(value[1], (str, int)) else "?"
        if value[0] == 2:
            action = value[2] if isinstance(value[2], str) else "?"
            action = action if re.fullmatch(r"[A-Za-z0-9]{1,48}", action) else "?"
            payload = _dict(value[3] if len(value) > 3 else {})
            direction = ("cp->csms" if action in OCPP_CP_ACTIONS else "csms->cp" if action in OCPP_CSMS_ACTIONS
                         else "unknown")
            if (direction, action) in self.calls or len(self.calls) < 256:
                self.calls[(direction, action)] += 1
            if len(self.pending) < 100_000:
                self.pending[mid] = action
            if action in OCPP_V201_ONLY:
                self.versions["2.0.1"] += 1
            elif action in OCPP_V16_ONLY:
                self.versions["1.6"] += 1
            self._call(action, payload)
        elif value[0] == 3:
            action = self.pending.pop(mid, None)
            if action is None:
                self.unpaired_results += 1
                return True
            payload = _dict(value[2])
            status = payload.get("status")
            if isinstance(status, str):
                k = (action, _txt(status, 24))
                if k in self.results or len(self.results) < 512:
                    self.results[k] += 1
            self._result(action, payload)
        else:
            self.pending.pop(mid, None)
            code = value[2] if isinstance(value[2], str) else "?"
            if code in self.errors or len(self.errors) < 64:
                self.errors[_txt(code, 40)] += 1
        return True

    def _id_token(self, payload):
        for f in _OCPP_ID_FIELDS:
            v = payload.get(f)
            if isinstance(v, dict):
                v = v.get("idToken")
            if isinstance(v, str) and v:
                self.id_tokens += 1
                self.id_token_lengths[len(v)] += 1

    def _setting(self, action, key, value):
        key = _txt(key, 64)
        if len(self.config_keys) < 256 or key in self.config_keys:
            self.config_keys[key] += 1
        if key.lower() == "securityprofile":
            try:
                self.security_profiles[int(str(value).strip())] += 1
            except ValueError:
                pass
        elif _OCPP_SECRET_NAME.search(key):
            ln = len(value) if isinstance(value, str) else None
            if len(self.secret_settings) < 128:
                self.secret_settings[(action, key, ln)] += 1

    def _call(self, action, p):
        self._id_token(p)
        if action == "BootNotification":
            cs = _dict(p.get("chargingStation"))
            ident = {"vendor": _txt(p.get("chargePointVendor") or cs.get("vendorName") or "", 40),
                     "model": _txt(p.get("chargePointModel") or cs.get("model") or "", 40),
                     "firmware_version": _txt(p.get("firmwareVersion") or cs.get("firmwareVersion") or "", 40),
                     "serial_present": bool(p.get("chargePointSerialNumber") or p.get("chargeBoxSerialNumber")
                                            or cs.get("serialNumber"))}
            if ident not in self.identities and len(self.identities) < 20:
                self.identities.append(ident)
        elif action == "ChangeConfiguration":
            self._setting(action, p.get("key", "?"), p.get("value"))
        elif action == "SetVariables":
            for sv in _list(p.get("setVariableData"))[:200]:
                sv = _dict(sv)
                comp = _txt(_dict(sv.get("component")).get("name", ""), 40)
                var = _txt(_dict(sv.get("variable")).get("name", ""), 40)
                self._setting(action, f"{comp}.{var}" if comp else var, sv.get("attributeValue"))
                if var == "SecurityProfile":
                    try:
                        self.security_profiles[int(str(sv.get("attributeValue")).strip())] += 1
                    except ValueError:
                        pass
        elif action in ("UpdateFirmware", "SignedUpdateFirmware", "PublishFirmware"):
            loc = p.get("location") or _dict(p.get("firmware")).get("location") or ""
            f = dict(_url_facts(loc), action=action,
                     signature_present=bool(_dict(p.get("firmware")).get("signature") or p.get("signature")),
                     signing_certificate_present=bool(_dict(p.get("firmware")).get("signingCertificate")))
            if len(self.firmware_urls) < 20 and f not in self.firmware_urls:
                self.firmware_urls.append(f)
        elif action in ("GetDiagnostics", "GetLog"):
            loc = p.get("location") or _dict(p.get("log")).get("remoteLocation") or ""
            f = dict(_url_facts(loc), action=action)
            if len(self.log_urls) < 20 and f not in self.log_urls:
                self.log_urls.append(f)
        elif action == "SetNetworkProfile":
            cd = _dict(p.get("connectionData"))
            sp = cd.get("securityProfile")
            if isinstance(sp, int) and not isinstance(sp, bool):
                self.security_profiles[sp] += 1
        elif action == "DataTransfer":
            vid = p.get("vendorId")
            if isinstance(vid, str) and (vid in self.vendor_ids or len(self.vendor_ids) < 32):
                self.vendor_ids[_txt(vid, 40)] += 1
        elif action == "SecurityEventNotification":
            t = p.get("type")
            if isinstance(t, str) and (t in self.security_events or len(self.security_events) < 32):
                self.security_events[_txt(t, 48)] += 1

    def _result(self, action, p):
        if action == "GetConfiguration":
            for kv in _list(p.get("configurationKey"))[:500]:
                kv = _dict(kv)
                self._setting("GetConfiguration.result", kv.get("key", "?"), kv.get("value"))
        elif action == "GetVariables":
            for gv in _list(p.get("getVariableResult"))[:500]:
                gv = _dict(gv)
                var = _txt(_dict(gv.get("variable")).get("name", ""), 40)
                comp = _txt(_dict(gv.get("component")).get("name", ""), 40)
                self._setting("GetVariables.result", f"{comp}.{var}" if comp else var, gv.get("attributeValue"))

    # ── result
    def summary(self):
        by_dir = {}
        for (d, a), n in self.calls.most_common(80):
            by_dir.setdefault(d, {})[a] = n
        return {"messages": self.messages, "calls": by_dir,
                "call_results": {f"{a}:{s}": n for (a, s), n in self.results.most_common(60)},
                "call_errors": dict(self.errors), "versions_inferred": dict(self.versions),
                "charging_station_identity": self.identities, "security_profiles_seen": dict(self.security_profiles),
                "configuration_keys": _top(self.config_keys, 60), "id_tokens_seen": self.id_tokens,
                "firmware_locations": self.firmware_urls, "log_upload_locations": self.log_urls,
                "data_transfer_vendors": dict(self.vendor_ids), "security_events": dict(self.security_events),
                "unpaired_results": self.unpaired_results, "malformed_frames": self.malformed}

    def observations(self, rep, ev=None, cleartext=None):
        ev = dict(ev or {})
        sent = {a: n for (d, a), n in self.calls.items() if d == "csms->cp"}
        for sp in sorted(self.security_profiles):
            if sp in (0, 1):
                rep.observe(f"ocpp-security-profile-{sp}", "high" if sp == 0 else "medium",
                            f"OCPP security profile {sp} in use / configured",
                            "Profile 0: no authentication of the charging station. Profile 1: HTTP Basic over an "
                            "unencrypted WebSocket (password readable on the path). Profiles 2/3 add TLS.",
                            dict(ev, security_profile=sp, occurrences=self.security_profiles[sp]))
        if self.secret_settings:
            items = [{"action": a, "key": k, "value_length": ln, "occurrences": n}
                     for (a, k, ln), n in self.secret_settings.most_common(20)]
            pushed = [i for i in items if not i["action"].endswith(".result")]
            rep.observe("ocpp-credential-in-messages", "high" if cleartext is not False else "medium",
                        "Credential-like OCPP configuration values carried in messages",
                        "AuthorizationKey / BasicAuthPassword / *Key* / *Password* values are set or read over "
                        "OCPP" + (" without TLS" if cleartext else "") + ". Names and lengths only; values never "
                        "printed.", dict(ev, settings=items, pushed_by_csms=len(pushed)))
        for action, sev in OCPP_ACTUATION.items():
            n = sent.get(action)
            if not n:
                continue
            statuses = {s: c for (a, s), c in self.results.items() if a == action and c}
            rep.observe("ocpp-remote-" + re.sub(r"(?<!^)(?=[A-Z])", "-", action).lower(), sev,
                        f"OCPP {action} sent by the CSMS",
                        "Remote command that drives or reconfigures the charging station; whoever controls the CSMS "
                        "side of the link (or can impersonate it) can issue it.", dict(ev, count=n, statuses=statuses))
        for f in self.firmware_urls:
            if f["scheme"] in ("http", "ftp"):
                rep.observe("ocpp-firmware-cleartext-url", "high", "Firmware update fetched over a cleartext URL",
                            "The charging station downloads the image over http / ftp: it can be replaced in transit "
                            "unless the image signature is verified.", dict(ev, **f))
            if f.get("userinfo_present"):
                rep.observe("ocpp-url-credentials", "high", "Credentials embedded in an OCPP URL",
                            "user:password@ in the firmware location (value never printed).", dict(ev, **f))
        if sent.get("UpdateFirmware") and not sent.get("SignedUpdateFirmware") and \
                not any(f.get("signature_present") for f in self.firmware_urls):
            rep.observe("ocpp-unsigned-firmware-update", "medium", "Firmware update without signature",
                        "OCPP 1.6 UpdateFirmware carries no signature (SignedUpdateFirmware of the security "
                        "whitepaper / OCPP 2.0.1 adds one).", dict(ev, count=sent["UpdateFirmware"]))
        for f in self.log_urls:
            if f["scheme"] in ("http", "ftp") or f.get("userinfo_present"):
                rep.observe("ocpp-log-upload-cleartext", "medium", "Diagnostics / log upload to a cleartext URL",
                            "Logs (which may contain identifiers and configuration) leave the station over http / "
                            "ftp or with credentials in the URL.", dict(ev, **f))
        if self.id_tokens:
            rep.observe("ocpp-id-tokens", "medium" if cleartext else "info", "Charging authorisation identifiers "
                        "exchanged" + (" in clear" if cleartext else ""),
                        "idTag / idToken values (RFID UIDs, contract ids) travel in Authorize / Start / Transaction "
                        "messages; they are replayable bearer identifiers. Values never printed.",
                        dict(ev, count=self.id_tokens, lengths=dict(self.id_token_lengths.most_common(5))))
        if self.errors:
            rep.observe("ocpp-call-errors", "low", "OCPP CALLERROR responses",
                        "Errors such as SecurityError / NotImplemented / FormationViolation show rejected or "
                        "malformed requests.", dict(ev, errors=dict(self.errors)))
        if self.security_events:
            rep.observe("ocpp-security-events", "info", "OCPP SecurityEventNotification reported by the station",
                        "Security events (firmware, settings, invalid certificates, reset) logged by the station.",
                        dict(ev, events=dict(self.security_events)))
        if self.vendor_ids:
            rep.observe("ocpp-data-transfer", "low", "Vendor-specific DataTransfer messages",
                        "Proprietary extensions outside the OCPP specification (review their authorisation).",
                        dict(ev, vendors=dict(self.vendor_ids)))


def ocpp_frames_in_text(text, max_per_line=4):
    """Yield (subprotocol hint, decoded frame) for every OCPP-J array found in one text line (linear: raw_decode
    from each `[2,"` / `[3,"` / `[4,"` start; at most `max_per_line` candidates per line)."""
    dec = json.JSONDecoder()
    k = 0
    for m in _OCPP_FRAME.finditer(text):
        if k >= max_per_line:
            break
        k += 1
        try:
            value, _ = dec.raw_decode(text, m.start())
        except (ValueError, RecursionError):
            continue
        yield value


def analyse_ocpp_log(rep, data):
    text = data.decode("utf-8", "replace")
    st = OcppStats()
    subprotos = Counter()
    lines = frames = seen = 0
    stripped = text.lstrip()
    if stripped.startswith("[") and not _OCPP_FRAME.match(stripped):
        try:                                  # a JSON file holding a list of frames
            whole = json.loads(stripped)
        except (ValueError, RecursionError):
            whole = None
        if isinstance(whole, list) and whole and all(isinstance(x, list) for x in whole[:50]):
            for v in whole[:OCPP_MAX_MESSAGES]:
                frames += st.frame(v)
            lines = len(whole)
    if not frames:
        for lm in _NONBLANK_LINE.finditer(text):         # blank lines skipped in C, not one by one in Python
            line = lm.group(0)
            seen += 1
            if seen > OCPP_MAX_LINES:
                rep.truncated = True
                rep.error(f"line cap reached ({OCPP_MAX_LINES}): the rest of the log is not analysed")
                break
            if line.isspace():
                continue
            lines += 1
            if "[" not in line and "ocpp" not in line.lower():
                continue
            if len(line) > 1_000_000:
                rep.error("line longer than 1 MB skipped")
                continue
            for m in _OCPP_SUBPROTO.finditer(line[:4096]):
                subprotos["ocpp" + m.group(1)] += 1
            for v in ocpp_frames_in_text(line):
                frames += st.frame(v)
    if not frames:
        raise Refused("no OCPP-J frame recognised (expected JSON arrays [2,\"id\",\"Action\",{...}] / [3,...] / "
                      "[4,...] in the log)")
    rep.level = "decoded"
    s = st.summary()
    s["lines"] = lines
    if subprotos:
        s["websocket_subprotocols"] = dict(subprotos)
    s["note"] = ("direction inferred from the OCPP action (who may initiate it); identifiers, keys and passwords "
                 "are reported by count / length only")
    rep.summary = s
    st.observations(rep, {"source": "log"})

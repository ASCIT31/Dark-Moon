# One of two independent shell-command analysers (kept separate on purpose, audit A1-06): this module (OT process
# ports) and src/privacy/gateway.py (_command_argv: placeholder positions). Not unwrapped here: chroot, faketime,
# firejail, ltrace, runuser, script, strace, su, tsocks, unshare and watch (only « su / runuser / script -c » is read
# here, as a nested shell); « builtin » is peeled here and by the gateway; the gateway peels only shell keywords,
# VAR=value, time, exec, nohup, command, builtin and timeout.
"""
OT process ports — code check of where an execute_command command sends bytes (audit F2, 03/12/2026).

Evaluated by ``execution_guard.classify`` for EVERY agent, on the command the toolbox will actually run (after the
privacy gateway rehydrated its placeholders), through the historical call point: this module only defines a rule;
``execution_guard_otev.RULES`` appends it, and ``execution_guard.py`` extends its rules with that list (unchanged).

What it refuses: a command that sends bytes to a port of an industrial process protocol —
  502 Modbus/TCP · 102 S7comm / ISO-TSAP (IEC 61850 MMS) · 44818 EtherNet/IP (+ 2222 implicit I/O) · 20000 DNP3 ·
  2404 IEC 60870-5-104 · 47808/udp BACnet/IP · 3671/udp KNXnet/IP · 4840 OPC UA · 34962-34964 PROFINET ·
  13400 DoIP · 29536 socketcand · 30490 SOME/IP · 15118/udp ISO 15118 SDP · 7400-7401/udp DDS/RTPS ·
  1911 / 4911 Niagara Fox (decision X1/X2, 03/12/2026)
— and ``zgrab2 dnp3`` (one TCP session + 100 Link Status frames, can evict the real master), unless the command is one
of the identification reads measured byte for byte in audit A3 §1.3: ``zgrab2 modbus|siemens|bacnet|fox`` on the
module's own port (fox: 1911 or 4911), and the nuclei network templates whose payload is an identification read (NUCLEI_IDENTIFICATION_
TEMPLATES: ENIP ListIdentity, S7 SZL identity). Port discovery without application payload (naabu SYN/CONNECT scan,
OpenBSD ``nc -z`` over TCP) is not an emission to the process protocol and is not refused (arbitration X1/X2,
03/12/2026: the orchestrator's OT detection relies on it); naabu's service probes (-sV/-sD/-uP/-nmap-cli) and a UDP
``nc -zu`` (it writes probe bytes) toward an OT port are.

How (STRUCTURE, not keywords): the command is tokenised quote-aware (single pass, linear), split into simple commands
(; & && || | newline ( ) and command substitutions), wrappers are peeled (sudo, env, timeout, xargs, nohup…), and for
each program the DESTINATIONS are extracted from its arguments: URLs (scheme default port included: opc.tcp → 4840),
host:port forms (socat TCP:h:p, ssh -L l:h:p, curl --connect-to, [v6]:p), port options (-p/--port/-port/--ports…, hydra
-s), positional ports of raw socket clients (nc/ncat/netcat/telnet), /dev/tcp|udp/<host>/<port> redirections,
port=/"port": key-values, inline interpreter code (python -c, perl -e, node -e, php -r, heredocs and here-strings: a
socket / HTTP primitive or an OT client library together with an OT port literal or an implicit OT default port), and
nested shells (bash -c, sh -c, su -c, eval, heredoc / pipe into a shell), recursively. nuclei: the target port, plus
the shipped network templates that hard-code an OT port (table below, measured on the Toolbox image) when the template
selection can reach them. zgrab2: the module and every port of its statement (CSV input included).
A command whose destination cannot be analysed (unbalanced quotes, a variable / command substitution in it) is
refused when an OT port number appears anywhere in it.

Two ports of the list are also common IT ports: 2222 (SSH on an alternate port) and 20000 (Usermin / Webmin). For
those two only, a TYPED IT client (ssh/scp/sftp, an HTTP(S)/TLS client on an http(s) URL…) is not refused — it speaks
SSH / HTTP, never EtherNet/IP or DNP3 frames; a raw byte emitter (nc, socat, telnet, /dev/tcp, interpreter code, curl
telnet:// or gopher://…) toward them is.

AN-12 (remediation 04/12/2026) — three precise rules, no per-tool exemption:
  * a nuclei information / maintenance form WITHOUT a target (-h, -version, -ut, -tl… with no -u / -l / -target /
    -resume / -uncover / -config and nothing on stdin) sends nothing to any host: its template selection is not checked
    (« nuclei -u <url> » with no selection stays refused, decision X1);
  * a TYPED client whose application protocol is IT (zgrab2 ssh | http | tls; git and kubectl on an ssh / http(s) URL;
    the TCP-only clients below) counts as typed on the shared ports 2222 / 20000;
  * the ports of the list that the process protocol uses over UDP ONLY (UDP_ONLY_PORTS: 47808 BACnet/IP, 3671
    KNXnet/IP, 15118 ISO 15118 SDP, 7400-7401 DDS/RTPS, 30490 SOME/IP-SD) are not reached by a TCP-ONLY client
    (_TCP_ONLY_CLIENTS: HTTP(S), PostgreSQL, MySQL, Redis clients — any destination they name; _TCP_URL_CLIENTS: ssh,
    scp, sftp, kubectl, git — their own ssh / http(s) URL only; never with --http3 / QUIC). A raw emitter (nc -u, socat UDP, /dev/udp, interpreter sendto…) toward them stays refused, as does
    any client toward the TCP process ports (502, 102, 4840, 2404, 1911, 13400…).

LIMIT (stated, not hidden): the Toolbox runs as root, on the host network, with docker.sock. A command that builds its
destination at run time from data the guard cannot see (a script file written by an earlier command, a port decoded
from base64 or computed, a nuclei template written by the agent) passes this check. It REDUCES the risk on every
analysable command; it does not remove it. The confined path to an OT port is darkmoon_ot_probe (catalogue reads,
operator lab scope).
"""

import re

# ── Ports ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
OT_PORTS = {
    502: "Modbus/TCP", 102: "S7comm / ISO-TSAP (IEC 61850 MMS)", 44818: "EtherNet/IP", 2222: "EtherNet/IP implicit I/O",
    20000: "DNP3", 2404: "IEC 60870-5-104", 47808: "BACnet/IP", 3671: "KNXnet/IP", 4840: "OPC UA",
    34962: "PROFINET RT", 34963: "PROFINET RT", 34964: "PROFINET CM",
    # decision X1/X2 (coordinator, 03/12/2026): bus / vehicle / robot / building process protocols named by the cards
    13400: "DoIP (diagnostics over IP)", 29536: "socketcand (CAN over IP)", 30490: "SOME/IP service discovery",
    15118: "ISO 15118 SDP", 7400: "DDS / RTPS discovery", 7401: "DDS / RTPS user traffic",
    1911: "Niagara Fox", 4911: "Niagara Fox over TLS",
}
# OT-registered ports that are also ordinary IT ports: a typed SSH / HTTP(S) client may use them (see module doc).
SHARED_IT_PORTS = frozenset((2222, 20000))
# Process protocols carried over UDP only on these ports (BACnet/IP Annex J, KNXnet/IP discovery / tunnelling over UDP,
# ISO 15118-2 SDP, DDS RTPS discovery / user traffic, AUTOSAR SOME/IP-SD): a TCP connection to the same number cannot
# deliver a single byte to them (AN-12). LIMIT: KNXnet/IP secure tunnelling over TCP (3671) and vendor RTPS-over-TCP
# transports exist; a TCP-only client there sends its own IT protocol (HTTP / PostgreSQL / Redis…), never a KNX or RTPS frame.
UDP_ONLY_PORTS = frozenset((47808, 3671, 15118, 7400, 7401, 30490))
_OT_NUM = re.compile(r"(?<![\w.$-])(502|102|44818|2222|20000|2404|47808|3671|4840|3496[234]|13400|29536|30490|"
                     r"15118|740[01]|1911|4911|iso-tsap|tsap)(?![\w.-])")
# Service names of the Toolbox's /etc/services (darkmoon-min/darkmoon:int3, 03/12/2026) that map to an OT port:
# « iso-tsap 102/tcp tsap ». nc, socat and bash /dev/tcp resolve them (review W19 M3: « nc 10.0.0.5 iso-tsap » = S7).
# Pinned against the image by tests/test_ot_port_guard.py when /etc/services carries them.
OT_SERVICE_NAMES = {"iso-tsap": 102, "tsap": 102}


def _port_of(token):
    """A port as the Toolbox tools read it: decimal (leading zeros kept: « 0502 » = 502), hexadecimal « 0x1f6 », or an
    OT service name of /etc/services. None when it is none of those."""
    t = (token or "").strip().lower()
    if re.fullmatch(r"\d{1,6}", t):
        return int(t)
    if re.fullmatch(r"0x[0-9a-f]{1,5}", t):
        return int(t, 16)
    return OT_SERVICE_NAMES.get(t)

# zgrab2 modules whose emitted bytes were measured in A3 §1.3 as identification reads, with their own port.
ZGRAB2_IDENTIFICATION = {"modbus": {502}, "siemens": {102}, "bacnet": {47808}, "fox": {1911, 4911}}

# nuclei network templates of the shipped nuclei-templates that hard-code an OT port (Toolbox darkmoon-min/darkmoon:int3,
# 03/12/2026: grep of « port: » over network/ and javascript/; pinned by tests/test_ot_port_guard.py when the
# templates directory is present). (path, id, tags, severity). Default nuclei selection (no -t/-tags/-id) runs them.
NUCLEI_OT_TEMPLATES = (
    ("network/detection/modbus-detect.yaml", "modbus-detect", "modbus,scada,ics,ot,network,tcp", "info"),
    ("network/enumeration/modicon-info.yaml", "modicon-info", "ics,modicon,schneider,detect,network,tcp,discovery", "info"),
    ("network/detection/ics/red-lion-enip-detect.yaml", "red-lion-enip-detect", "ics,redlion,detect,network,tcp,discovery", "info"),
    ("network/detection/ics/schneider-modicon/schneider-modicon-340-detect.yaml", "schneider-modicon-340-detect",
     "ics,schenider,modicon,detect,network,discovery", "info"),
    ("network/detection/ics/schneider-modicon/schneider-modicon-580-detect.yaml", "schneider-modicon-580-detect",
     "ics,schenider,modicon,detect,network,discovery", "info"),
    ("network/detection/ics/siemens/siemens-s7-detect.yaml", "siemens-s7-detect",
     "ics,siemens,simatic,s7,s7comm,detect,network,tcp", "info"),
    ("network/honeypot/conpot-siemens-honeypot-detect.yaml", "conpot-siemens-honeypot-detect",
     "conpot,siemens,honeypot,ir,cti,network,tcp,discovery", "info"),
    ("network/honeypot/snap7-honeypot-default-config.yaml", "snap7-honeypot-default-config",
     "ics,s7comm,detect,honeypot,network,tcp", "info"),
    ("network/enumeration/niagara-fox-info-enum.yaml", "niagara-fox-info-enum",
     "network,fox,niagara,enum,tcp,tls,discovery", "info"),
    ("network/honeypot/cpppo-ethernetip-cip-honeypot.yaml", "cpppo-ethernetip-cip-honeypot", "ics,cip,honeypot,network,tcp",
     "info"),
) + tuple(
    (f"network/detection/ics/allen-bradley/allen-bradley-{m}-detect.yaml", f"allen-bradley-{m}-detect",
     f"ics,allen-bradley,{t},detect,network,tcp,discovery", "info")
    for m, t in (("slc-500", "slc-500"), ("plc5", "plc-5"), ("micro800", "micro800"), ("guardplc", "guardplc"),
                 ("micrologix", "micrologix"), ("compactlogix", "compactlogix")))
# Of those, the templates whose bytes are an IDENTIFICATION read (payloads read in the image, 03/12/2026), equal to a
# darkmoon_ot_probe catalogue operation: ENIP ListIdentity (command 0x63, 24-byte header: the 6 allen-bradley-* and
# cpppo), S7 COTP connect + Setup Communication + SZL 0x0011 read (siemens-s7-detect, snap7-honeypot; conpot: COTP
# connect only), Niagara « fox a 1 -1 fox hello » (niagara-fox-info-enum, = zgrab2 fox). A selection that reaches ONLY
# these is not refused. The others stay refused: modbus-detect (FC 3 read
# of holding register 0: process data, not identification), schneider-modicon-340/580-detect and modicon-info (UMAS
# 0x5A, proprietary), red-lion-enip-detect (undocumented bytes to port 502).
NUCLEI_IDENTIFICATION_TEMPLATES = frozenset(
    ("siemens-s7-detect", "snap7-honeypot-default-config", "conpot-siemens-honeypot-detect",
     "cpppo-ethernetip-cip-honeypot", "niagara-fox-info-enum") + tuple(f"allen-bradley-{m}-detect" for m in (
        "slc-500", "plc5", "micro800", "guardplc", "micrologix", "compactlogix")))
# Port(s) each identification template targets (its « port: » lines in the image). A nuclei run whose selection is ONLY
# such templates (-id, or -t naming their files) may name that port in its target (« -u h:102 -id siemens-s7-detect »,
# campaign Q1 03/12): the template sends its identification frames there anyway.
NUCLEI_IDENTIFICATION_PORTS = {
    "siemens-s7-detect": {102}, "snap7-honeypot-default-config": {102}, "conpot-siemens-honeypot-detect": {102},
    "cpppo-ethernetip-cip-honeypot": {44818}, "niagara-fox-info-enum": {1911, 4911},
    **{f"allen-bradley-{m}-detect": {44818} for m in ("slc-500", "plc5", "micro800", "guardplc", "micrologix",
                                                      "compactlogix")},
}
NUCLEI_TEMPLATES_ROOTS = ("/root/nuclei-templates/", "~/nuclei-templates/", "nuclei-templates/")

# ── Program classes ───────────────────────────────────────────────────────────────────────────────────────────────────
# Text / file tools: their ARGUMENTS are data, never a destination (a redirection to /dev/tcp is checked separately).
_TEXT_TOOLS = frozenset((
    "grep egrep fgrep rg ag ack echo printf cat tac less more head tail jq yq sed awk gawk strings ls file wc sort uniq "
    "cut tr xxd hexdump od tee column diff cmp zcat zgrep unzip tar base64 nl fold fmt rev true false test searchsploit "
    "man mkdir cp mv rm touch chmod chown ln stat readlink realpath basename dirname date sleep seq yes md5sum sha1sum "
    "sha256sum gzip gunzip bzip2 xz zip 7z binwalk unsquashfs sasquatch jefferson ubireader_extract_images firmwalker "
    "objdump readelf nm hashcat john python-config which type export unset read cd pwd mktemp").split())
_HTTP_CLIENTS = frozenset(("curl", "wget", "http", "https", "xh", "httpie"))
_RAW_SOCKET_CLIENTS = frozenset(("nc", "ncat", "netcat", "telnet", "socat", "websocat", "wscat"))
_SHELLS = frozenset(("bash", "sh", "zsh", "dash", "ksh", "ash", "busybox"))
_INTERPRETER = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|perl[\d.]*|ruby[\d.]*|node(?:js)?|php[\d.]*|lua[\d.]*|"
                          r"luajit|pwsh|powershell|tclsh[\d.]*|rscript|julia|deno|bun|irb|jshell|groovy)$")
_CODE_FLAGS = {"python": ("-c",), "pypy": ("-c",), "perl": ("-e", "-E"), "ruby": ("-e",), "irb": ("-e",),
               "node": ("-e", "--eval", "-p", "--print"), "nodejs": ("-e", "--eval", "-p", "--print"),
               "php": ("-r",), "lua": ("-e",), "luajit": ("-e",), "pwsh": ("-c", "-command"),
               "powershell": ("-c", "-command"), "deno": ("eval",), "bun": ("-e", "--eval")}
# Port scanners: SYN / CONNECT without application payload. nmap, masscan and rustscan are not in the Toolbox
# (allowlist.py); naabu is, and its service probes are checked below.
_SCANNERS = frozenset(("naabu", "nmap", "masscan", "rustscan"))
_NAABU_PROBE_FLAGS = frozenset(("-sv", "-sd", "-service-discovery", "-service-version", "-sv-fast", "-up",
                                "-udp-probes", "-nmap", "-nmap-cli"))
# Typed IT clients: on the two shared ports they speak SSH / HTTP / TLS, never a process protocol.
_TYPED_IT_CLIENTS = frozenset((
    "ssh scp sftp sshpass ssh-keyscan ssh-audit curl wget http https xh httpie httpx testssl.sh testssl openssl "
    "whatweb wafw00f ffuf dirb gobuster feroxbuster katana sqlmap wpscan cmseek arjun nikto hydra netexec nxc "
    "crackmapexec lightpanda nuclei finalrecon grpcurl").split())
_TYPED_SCHEMES = frozenset(("http", "https", "ws", "wss", "ssh", "sftp", "scp", "ftp", "ftps"))
# AN-12: clients that only ever open TCP connections and speak an IT protocol (HTTP(S), PostgreSQL, MySQL, Redis): every
# destination they name (URL with a _TYPED_SCHEMES scheme, host:port, port option) is a TCP one; never with an --http3 /
# QUIC switch.
_TCP_ONLY_CLIENTS = frozenset("curl wget http https xh httpie httpx psql mysql mariadb redis-cli".split())
# Clients that also run or forward OTHER commands / bytes (ssh h <cmd>, ssh -L, kubectl exec … -- <cmd>, git -c
# core.sshCommand=…): only their own URL (ssh:// · http(s):// · …) is a TCP IT destination; their other arguments keep
# their previous kind.
_TCP_URL_CLIENTS = _TCP_ONLY_CLIENTS | frozenset("ssh scp sftp kubectl git".split())
_UDP_SWITCH = re.compile(r"(?i)http3|quic")


def _proto_default_untyped(prog, args):
    """R4-N1: « curl --proto-default <scheme> » gives that protocol to every scheme-less URL. Unless it is a typed TCP
    scheme, those destinations are judged as the same URL written with its scheme (« curl tftp://h:port » = UDP): raw."""
    if prog != "curl":
        return False
    for k, a in enumerate(args):
        if a.lower().startswith("--proto-d"):          # --proto-default (older curl builds accept the abbreviation)
            return (args[k + 1].lower() if k + 1 < len(args) else "") not in _TYPED_SCHEMES
    return False
# zgrab2 modules whose protocol is IT (one TCP connection speaking SSH / HTTP / TLS).
_ZGRAB2_IT_MODULES = frozenset(("ssh", "http", "tls"))
# Programs where -p is NOT a destination port (password, source port, delay, parameter, proxy, publish…).
_P_NOT_PORT = frozenset(("nc ncat netcat hydra medusa netexec nxc crackmapexec cme sshpass mysql mariadb sqlmap ffuf "
                         "wfuzz xargs docker podman kubectl unzip git").split())
_PORT_OPTS = frozenset(("-p", "--port", "-port", "--ports", "-ports", "--dport", "--dst-port", "--rport", "-rport",
                        "--remote-port", "--target-port", "-target-port"))
_WRAPPERS = frozenset(("sudo", "doas", "env", "nohup", "time", "exec", "command", "stdbuf", "nice", "ionice", "setsid",
                       "proxychains", "proxychains4", "torsocks", "unbuffer", "xargs", "builtin", "chrt", "taskset",
                       "flock", "nsenter"))
_WRAPPER_VALUE_OPTS = {"sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"}, "doas": {"-u", "-C"},
                       "env": {"-u", "-C", "--unset", "--chdir"}, "nice": {"-n", "--adjustment"},
                       "ionice": {"-c", "-n", "-p", "-P", "-u"}, "xargs": {"-I", "-n", "-P", "-L", "-s", "-d", "-a",
                                                                         "-E", "--max-args", "--max-procs"},
                       "stdbuf": {"-i", "-o", "-e"}, "taskset": set(), "chrt": set(), "flock": {"-w", "-E"},
                       "nsenter": {"-t", "--target"}}
_KEYWORDS = frozenset(("if then else elif fi do done while until for in case esac function select ! { } [[ ]] "
                       "coproc").split())
_DECODERS = re.compile(r"\b(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r|openssl\s+(?:enc|base64)\b[^|]*-d|uudecode|"
                       r"gunzip|zcat|rev)\b")

# Interpreter code: a network primitive or an OT client library (implicit OT default port).
_CODE_NET = re.compile(
    r"\bsocket\b|create_connection|\.connect(?:_ex)?\s*\(|\bsendto\s*\(|open_connection|open_datagram_endpoint|"
    r"\bremote\s*\(|\bSocket\s*\(|TCPSocket|UDPSocket|IO::Socket|fsockopen|stream_socket_client|"
    r"\bnet\.(?:connect|createConnection|Socket)|\bdgram\b|\bhttp\.client\b|\brequests\.|\burllib|\burlopen|"
    r"\bhttpx\.|\baiohttp\b|websocket|\bTelnet\s*\(|telnetlib|\bscapy\b|\bsr1?\s*\(|\bsendp?\s*\(|Net::|\bLWP\b|"
    r"HTTP::Tiny|\bfetch\s*\(|XMLHttpRequest|Invoke-WebRequest|TcpClient|UdpClient|Test-NetConnection|\bpwn\b")
_CODE_OT_LIB = re.compile(
    r"\b(?:import|from|require|use)\b[^\n;]{0,80}?(?<![\w.])(?:pymodbus|pyModbusTCP|umodbus|modbus_tk|minimalmodbus|"
    r"snap7|pycomm3|cpppo|pylogix|BAC0|bacpypes\d?|asyncua|opcua|pydnp3|opendnp3|c104|lib60870|xknx|pyiec61850|"
    r"iec61850|jsmodbus|modbus-serial|node-snap7|node-opcua|node-bacnet)(?![\w-])|"
    r"\bModbus(?:Tcp|Udp)Client\s*\(|\bsnap7\s*\.\s*client\b|\b(?:LogixDriver|CIPDriver|SLCDriver)\s*\(|"
    r"\bBAC0\s*\.\s*(?:lite|connect)\s*\(")
_CODE_OT_LIB_ACTION = re.compile(r"\.connect\s*\(|\b\w*(?:Client|Driver|lite)\s*\(|(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}"
                                 r"(?![\w.])|localhost")

_URL = re.compile(r"([A-Za-z][\w+.-]{0,15})://(\[[0-9A-Fa-f:.%\w]{1,64}\]|[^\s/:?#'\"\[\]@]{0,253}@?[^\s/:?#'\"\[\]]{0,253})"
                  r"(?::(\d{1,5}))?")
_URL_DEFAULT_PORTS = {"opc.tcp": 4840, "modbus": 502, "modbus-tcp": 502, "s7": 102, "iso-on-tcp": 102, "dnp3": 20000,
                      "iec104": 2404, "bacnet": 47808, "knx": 3671, "enip": 44818}
# host:port as a WHOLE argument (socat TCP4:h:p,opt · ssh -L l:h:p · --connect-to ::h:p · h:p · [v6]:p · user@h:p):
# never a substring of a body, a header, a query string or code (review W19 M2: « user(id:102) », « X-Request-Id:4840 »).
_HOSTPORT_ARG = re.compile(r"^(?:.{0,512}[:@])?(\[[0-9A-Fa-f:.%\w]{2,64}\]|[A-Za-z0-9][A-Za-z0-9._-]{0,252})"
                           r":([A-Za-z0-9-]{1,16})(?:[,/?#][^\s]{0,512})?$")
_KEYPORT = re.compile(r"(?i)(?:^|[^\w])(?:r?port|dport|dst_port|target_port|remote_port)[\"']?\s{0,3}[:=]\s{0,3}[\"']?"
                      r"(\d{1,5})(?!\d)")
_DEVNET = re.compile(r"/dev/(tcp|udp)/([^/\s'\"]{1,253})/([^\s'\";|&)<>]{1,12})")
_HOSTLIKE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|\[?[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}\]?|localhost|"
                       r"(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z][A-Za-z0-9-]{0,62})$")
_PORTLIST = re.compile(r"^(?:[TUSPtusp]?:?[\d,\-]+|0x[0-9a-fA-F]{1,5}|iso-tsap|tsap)$")
# Options whose value is DATA sent to the destination (body, header, cookie, credentials…), never a destination.
_PAYLOAD_OPTS = frozenset((
    "-d --data --data-raw --data-binary --data-urlencode --data-ascii --json -H --header --headers -F --form "
    "--form-string -b --cookie -A --user-agent -e --referer --url-query --post-data --post-file --body-data --body-file "
    "--password --pass --query --filter --jq -var --var -q --param -body --body").split())
_HTTPIE = frozenset(("http", "https", "xh", "httpie"))


# Longest command of the measured corpora (W17C + W17B campaigns): 7 524 characters. Beyond this bound a command is
# treated as not analysable (refused when an OT port number appears in it), so the check stays well under 0.1 s.
MAX_ANALYSED_CHARS = 32 * 1024


class Refusal(Exception):
    pass


# ── Tokeniser ─────────────────────────────────────────────────────────────────────────────────────────────────────────
_TOK = re.compile(r"""[ \t\r]+|'[^']*'|"(?:\\[\s\S]|[^"\\])*"|\$'(?:\\[\s\S]|[^'\\])*'|\\[\s\S]|\\$|&&|\|\||;;|<<<|<<-|<<|>>|>&|<&|&>>?|"""
                  r"""[;&|()<>\n`]|#|[^ \t\r\n'"\\;&|()<>`#][^ \t\r\n'"\\;&|()<>`]*|['"]""")


class _Cmd:
    __slots__ = ("words", "dyn", "heredocs", "redirs", "pipe")

    def __init__(self, pipe):
        self.words, self.dyn, self.heredocs, self.redirs, self.pipe = [], [], [], [], pipe


def _parse(s):
    """Simple commands of a shell command line: [_Cmd] with words (unquoted), per-word « dynamic » flag ($ or `),
    heredoc / here-string bodies and redirection targets; .pipe groups the stages of one pipeline. Linear: one regex
    match per token, heredoc bodies taken by str.find. Raises Refusal("unanalysable") on an unclosed quote."""
    cmds, pipe, cur = [], 0, None
    word, wdyn, inword = [], False, False
    pending_heredoc, expect = [], None            # expect: "redir" / "heredoc" / "herestring" for the next word
    i, n = 0, len(s)

    def flush():
        nonlocal word, wdyn, inword, expect, cur
        if not inword:
            return
        w = "".join(word)
        if cur is None:
            cur = _Cmd(pipe)
            cmds.append(cur)
        if expect == "heredoc":
            pending_heredoc.append((cur, w))
        elif expect == "herestring":
            cur.heredocs.append(w)
        elif expect == "redir":
            cur.redirs.append(w)
        else:
            cur.words.append(w)
            cur.dyn.append(wdyn)
        word, wdyn, inword, expect = [], False, False, None

    while i < n:
        m = _TOK.match(s, i)
        if m is None:                                # defensive: every character is covered by _TOK
            raise Refusal("untokenisable")
        tok = m.group()
        if tok[0] == "#" and not inword:             # comment to the end of the line
            k = s.find("\n", i)
            i = n if k < 0 else k
            continue
        i = m.end()
        c = tok[0]
        if tok in ("'", '"'):
            raise Refusal("unbalanced quote")
        if c in " \t\r":
            flush()
        elif c == "'":
            word.append(tok[1:-1])
            inword = True
        elif c == '"':
            body = tok[1:-1]
            if "$" in body or "`" in body:
                wdyn = True
            word.append(re.sub(r"\\(.)", r"\1", body))
            inword = True
        elif tok.startswith("$'"):
            word.append(tok[2:-1])
            inword = True
        elif c == "\\":
            if tok == "\\\n":                         # line continuation
                continue
            word.append(tok[1:])
            inword = True
        elif tok in ("<<", "<<-"):
            flush()
            expect = "heredoc"
        elif tok == "<<<":
            flush()
            expect = "herestring"
        elif tok in ("<", ">", ">>", ">&", "<&", "&>", "&>>"):
            flush()
            expect = "redir"
        elif tok == "\n" or tok in (";", "&", "&&", "||", ";;", "(", ")", "`", "|"):
            flush()
            if tok == "|":
                cur = None                           # next stage, same pipeline
            else:
                cur, pipe = None, pipe + 1
            if tok == "\n" and pending_heredoc:
                for owner, delim in pending_heredoc:     # bodies follow the line, in order, each up to its delimiter
                    start = j = i
                    while True:
                        k = s.find("\n", j)
                        line = s[j:] if k < 0 else s[j:k]
                        if line.strip() == delim or k < 0:
                            owner.heredocs.append(s[start:j] if line.strip() == delim else s[start:])
                            i = n if k < 0 else k + 1
                            break
                        j = k + 1
                pending_heredoc = []
        else:                                        # plain run, possibly with $ / ${ / $(
            if "$" in tok:
                wdyn = True
            word.append(tok)
            inword = True
    flush()
    return [c for c in cmds if c.words or c.heredocs or c.redirs]


# ── Helpers ───────────────────────────────────────────────────────────────────────────────────────────────────────────
def _prog(word):
    return word.strip().rsplit("/", 1)[-1].lower()


def _ports_of_list(value):
    """Ports of a -p style value: « 502 », « 80,502 », « 1-1000 », « - » (all), « T:502,U:47808 », « iso-tsap »."""
    out = set()
    v = value.strip()
    if v in ("-", "all", "full", "1-65535", "0-65535"):
        return set(OT_PORTS)
    for item in v.split(","):
        item = re.sub(r"^[TUSPtusp]:", "", item.strip())
        single = _port_of(item)
        if single is not None:
            out.add(single)
        else:
            m = re.fullmatch(r"(\d{0,5})-(\d{0,5})", item)
            if m:
                lo = int(m.group(1) or 1)
                hi = int(m.group(2) or 65535)
                out.update(p for p in OT_PORTS if lo <= p <= hi)
    return out


def _peel(words, dyn):
    """Skip VAR=val assignments, shell keywords and wrappers (with their option values). Returns (index, assignments)."""
    k, assigns = 0, []
    while k < len(words):
        w = words[k]
        lw = w.lower()
        if re.match(r"^[A-Za-z_]\w*=", w):
            assigns.append(w)
            k += 1
            continue
        if lw in _KEYWORDS:
            k += 1
            if lw in ("for", "select", "case"):
                return len(words), assigns           # « for p in 502 102 » : the list is data (dynamic use is caught)
            continue
        p = _prog(w)
        if p == "timeout":
            k += 1
            while k < len(words) and (words[k].startswith("-") or re.match(r"^\d+(?:\.\d+)?[smhd]?$", words[k])):
                if words[k] in ("-s", "-k", "--signal", "--kill-after"):
                    k += 1
                k += 1
            continue
        if p in _WRAPPERS:
            vals = _WRAPPER_VALUE_OPTS.get(p, set())
            k += 1
            while k < len(words) and (words[k].startswith("-") or (p == "env" and re.match(r"^[A-Za-z_]\w*=", words[k]))
                                      or (p in ("taskset", "chrt") and re.match(r"^[\dxa-fA-F,-]+$", words[k]))):
                if p == "env" and "=" in words[k] and not words[k].startswith("-"):
                    assigns.append(words[k])
                if words[k] in vals:
                    k += 1
                k += 1
            continue
        break
    return k, assigns


class _Ctx:
    __slots__ = ("depth", "hits", "reasons")

    def __init__(self):
        self.depth = 0
        self.hits = []          # (port, kind, where)
        self.reasons = []       # non-port refusals (zgrab2 dnp3, nuclei OT templates, unanalysable…)


def _hit(ctx, port, kind, where):
    if port in OT_PORTS:
        ctx.hits.append((port, kind, where))


def _url_hits(ctx, text, prog, where, udp=False):
    for m in _URL.finditer(text):
        scheme = m.group(1).lower()
        port = int(m.group(3)) if m.group(3) else _URL_DEFAULT_PORTS.get(scheme)
        if port is None:
            continue
        tcp = prog in _TCP_URL_CLIENTS and scheme in _TYPED_SCHEMES and not udp
        typed = prog in _TYPED_IT_CLIENTS and scheme in _TYPED_SCHEMES
        _hit(ctx, port, "tcp" if tcp else "typed" if typed else "raw", where)


def _strip_urls(text):
    return _URL.sub(" ", text)


_CODE_CONN = re.compile(r"(?:create_connection|\bconnect(?:_ex)?|\bsendto|open_connection|open_datagram_endpoint|"
                        r"\bremote|\bSocket|TCPSocket|UDPSocket|fsockopen|stream_socket_client|createConnection|"
                        r"createSocket|\bTelnet|TcpClient|UdpClient|INET6?->new|Test-NetConnection)\s*\(")
_CODE_PORTVAR = re.compile(r"(?i)\b\w{0,20}port\w{0,20}[\"']?\s{0,3}(?:=>|=|:)\s{0,3}[\"']?(\d{1,5}|iso-tsap|tsap)\b")


def _conn_spans(code):
    """The argument text of each connection call (socket connect / create_connection / sendto / remote / net.connect…),
    up to its closing parenthesis (bounded)."""
    for m in _CODE_CONN.finditer(code):
        depth, j, end = 1, m.end(), min(len(code), m.end() + 400)
        while j < end and depth:
            depth += {"(": 1, ")": -1}.get(code[j], 0)
            j += 1
        yield code[m.end():j]


def _code_hits(ctx, code, where):
    """Inline interpreter code (review W19 M2: an OT number elsewhere — a timeout, a sleep, an id in a request — is not a
    destination): an OT port literal or service name IN the arguments of a connection call, or assigned to a variable
    / keyword named *port*, in code that opens a socket; or an OT client library opening a connection (its default
    port is an OT port)."""
    _url_hits(ctx, code, "", where + " (code url)")
    bare = _strip_urls(code)
    if _CODE_NET.search(bare):
        for span in _conn_spans(bare):
            for m in _OT_NUM.finditer(span):
                _hit(ctx, _port_of(m.group(1)), "raw", where + " (code: connection argument)")
            if ("$" in span or "`" in span) and _OT_NUM.search(code):
                ctx.reasons.append(f"{where}: connection call with a run-time value and an OT port number in the code")
        for m in _CODE_PORTVAR.finditer(bare):
            p = _port_of(m.group(1))
            if p is not None:
                _hit(ctx, p, "raw", where + " (code: port variable)")
    if _CODE_OT_LIB.search(code) and _CODE_OT_LIB_ACTION.search(code):
        ctx.reasons.append(f"{where}: OT protocol client library opening a connection (implicit OT port)")


# ── nuclei ────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _opt_values(args, names):
    out = []
    k = 0
    while k < len(args):
        a = args[k]
        key, eq, val = a.partition("=")
        if key in names:
            if eq:
                out.append(val)
            elif k + 1 < len(args):
                out.append(args[k + 1])
                k += 1
            else:
                out.append("")
        k += 1
    return out


def _csv(values):
    return {x.strip().lower() for v in values for x in v.split(",") if x.strip()}


def _tpl_path(p):
    p = p.strip()
    for root in NUCLEI_TEMPLATES_ROOTS:
        if p.startswith(root):
            p = p[len(root):]
    return p.lstrip("./") if not p.startswith("/") else p


def _nuclei_identification_ports(args):
    """The ports an identification-only nuclei selection may target, or None. Only when the selection is exactly a set
    of identification templates: by -id, or by -t naming their files — no -tags / -w / -as / -tc / -nt / remote
    template, no other id or path."""
    ids = _csv(_opt_values(args, {"-id", "-template-id", "--template-id"}))
    paths = [_tpl_path(v) for v in _opt_values(args, {"-t", "-templates", "--templates"})]
    others = _opt_values(args, {"-tags", "--tags", "-itags", "-include-tags", "-w", "-workflows", "-tu", "-template-url",
                                "-wu", "-workflow-url", "-tc", "-template-condition"}) + \
        [a for a in args if a in ("-as", "-automatic-scan", "-nt", "-new-templates")]
    if others or not (ids or paths):
        return None
    by_path = {p: tid for p, tid, *_ in NUCLEI_OT_TEMPLATES}
    chosen = set(ids)
    for p in paths:
        if p not in by_path:
            return None
        chosen.add(by_path[p])
    if not chosen <= set(NUCLEI_IDENTIFICATION_PORTS):
        return None
    return set().union(*(NUCLEI_IDENTIFICATION_PORTS[t] for t in chosen))


def _nuclei(ctx, args, where):
    sel_t = [_tpl_path(v) for v in _opt_values(args, {"-t", "-templates", "--templates"})]
    sel_tags = _csv(_opt_values(args, {"-tags", "--tags", "-itags", "-include-tags"}))
    sel_id = _csv(_opt_values(args, {"-id", "-template-id", "--template-id"}))
    remote = _opt_values(args, {"-w", "-workflows", "-tu", "-template-url", "-wu", "-workflow-url", "-tc",
                                "-template-condition"}) + [a for a in args if a in ("-as", "-automatic-scan", "-nt",
                                                                                    "-new-templates")]
    types = _csv(_opt_values(args, {"-pt", "-type", "--type"}))
    ex_types = _csv(_opt_values(args, {"-ept", "-exclude-type"}))
    ex_tags = _csv(_opt_values(args, {"-etags", "-exclude-tags"}))
    ex_t = [_tpl_path(v) for v in _opt_values(args, {"-et", "-exclude-templates"})]
    ex_id = _csv(_opt_values(args, {"-eid", "-exclude-id"}))
    sev = _csv(_opt_values(args, {"-s", "-severity"}))
    ex_sev = _csv(_opt_values(args, {"-es", "-exclude-severity"}))
    if (types and "network" not in types) or "network" in ex_types:
        return
    everything = not (sel_t or sel_tags or sel_id or remote)
    reach = []
    for path, tid, tags, severity in NUCLEI_OT_TEMPLATES:
        tagset = set(tags.split(","))
        chosen = everything or bool(remote) or any(path.startswith(t.rstrip("/") + "/") or path == t or t in ("", "network")
                                                   for t in sel_t) \
            or bool(tagset & sel_tags) or tid in sel_id
        if not chosen:
            continue
        if tagset & ex_tags or tid in ex_id or any(path == e or path.startswith(e.rstrip("/") + "/") for e in ex_t):
            continue
        if (sev and severity not in sev) or severity in ex_sev:
            continue
        if tid not in NUCLEI_IDENTIFICATION_TEMPLATES:
            reach.append(tid)
    if reach:
        ctx.reasons.append(f"{where}: nuclei selection reaches network templates that send non-identification bytes to an OT port "
                           f"({', '.join(reach[:4])}{'…' if len(reach) > 4 else ''})")


# ── zgrab2 / naabu ────────────────────────────────────────────────────────────────────────────────────────────────────
_ZG_VALUE = {"-s", "-b", "-f", "-l", "-m", "-o", "-u", "-t", "-n", "-p", "-c", "--config", "--senders", "--port",
             "--input-file", "--output-file", "--log-file", "--metadata-file", "--blocklist-file", "--name",
             "--target-timeout", "--connect-timeout", "--unit-id", "--object-id", "--request-id"}


def _zgrab2(ctx, args, stmt_text, where):
    module, k = None, 0
    while k < len(args):
        a = args[k]
        if a.startswith("-"):
            if a in _ZG_VALUE and "=" not in a:
                k += 1
            k += 1
            continue
        module = a.lower()
        break
    if module == "dnp3":
        ctx.reasons.append(f"{where}: zgrab2 dnp3 (a new TCP session + 100 DNP3 Link Status frames; can evict the master)")
        return
    if module == "multiple":
        ctx.reasons.append(f"{where}: zgrab2 multiple (modules from a config file the guard cannot see)")
        return
    own = ZGRAB2_IDENTIFICATION.get(module or "", set())
    ports = {int(m.group(1)) for m in _OT_NUM.finditer(stmt_text)}
    ports |= {p for v in _opt_values(args, {"-p", "--port"}) for p in _ports_of_list(v)}
    kind = "typed" if module in _ZGRAB2_IT_MODULES else "raw"     # AN-12: SSH / HTTP / TLS on a shared port
    for p in ports:
        if p not in own:
            _hit(ctx, p, kind, f"{where} (zgrab2 {module})")


def _naabu(ctx, args, where):
    low = {a.split("=", 1)[0].lower() for a in args}
    if not (low & _NAABU_PROBE_FLAGS):
        return                                     # SYN / CONNECT discovery: no application payload
    vals = _opt_values(args, {"-p", "-port", "--port", "-ports"})
    if not vals:
        ctx.reasons.append(f"{where}: naabu service probes without an explicit port list (may include OT ports)")
        return
    for v in vals:
        for p in _ports_of_list(v):
            _hit(ctx, p, "raw", where + " (naabu service probe)")


# ── Generic arguments ─────────────────────────────────────────────────────────────────────────────────────────────────
def _generic(ctx, prog, args, dyn, where):
    """Destinations named by the arguments of one program: URLs, whole-argument host:port forms, port options and, for
    raw clients (or a host-like positional), positional ports. Values of DATA options (body, header, cookie,
    credentials) and httpie request items are not destinations (review W19 M2)."""
    udp = any(_UDP_SWITCH.search(a) for a in args)
    typed = "typed" if prog in _TYPED_IT_CLIENTS else "raw"
    raw_client = prog in _RAW_SOCKET_CLIENTS
    kind = "raw" if raw_client else "tcp" if prog in _TCP_ONLY_CLIENTS and not udp else typed
    # R8-N2: « redis-cli --pipe » copies its standard input to the socket unchanged: a raw byte emitter, not a typed client
    if _proto_default_untyped(prog, args) or (prog == "redis-cli" and "--pipe" in args):
        kind = "raw"
    p_is_port = prog not in _P_NOT_PORT
    payload = set(_PAYLOAD_OPTS)
    if not p_is_port:
        payload.add("-p")
    if prog in ("curl", "wget"):
        payload |= {"-u", "--user", "-U"}
    hostlike = any(_HOSTLIKE.match(a.strip("[],")) for a in args)
    seen_url = False
    prev_opt = False
    k = 0
    while k < len(args):
        a = args[k]
        key, eq, val = a.partition("=")
        _url_hits(ctx, a, prog, where, udp)         # a URL anywhere (a body URL = SSRF toward that port: still refused)
        if a.startswith("-") and key in payload:
            k += 1 if eq else 2
            prev_opt = False
            continue
        if prog in _HTTPIE and not a.startswith("-"):
            if seen_url:                            # request items: Header:value, field=value, field:=json
                k += 1
                continue
            seen_url = True
        rest = _strip_urls(a)
        m = _HOSTPORT_ARG.match(rest) if rest.strip() == a.strip() or "://" not in a else None
        if m:
            p = _port_of(m.group(2))
            if p is not None:
                _hit(ctx, p, kind, where)
        if not typed == "typed":
            for km in _KEYPORT.finditer(rest):
                _hit(ctx, int(km.group(1)), kind, where)
        # port options
        opt = key.lower() if a.startswith("-") else ""
        is_port_opt = opt in _PORT_OPTS and (p_is_port or opt != "-p") or (prog == "hydra" and key == "-s") \
            or (prog in ("scp", "sftp") and key == "-P") or (prog in ("netexec", "nxc", "crackmapexec") and key == "--port")
        if is_port_opt:
            v = val if eq else (args[k + 1] if k + 1 < len(args) else "")
            if _PORTLIST.match(v or "x"):
                for p in _ports_of_list(v):
                    _hit(ctx, p, kind, where + f" ({key})")
            if not eq:
                k += 1
            prev_opt = False
            k += 1
            continue
        if p_is_port and re.fullmatch(r"-p\d[\d,\-]*", a) and prog not in ("mysql", "mariadb"):
            for p in _ports_of_list(a[2:]):
                _hit(ctx, p, kind, where + " (-p)")
        # positional ports
        if not a.startswith("-") and not prev_opt:
            if re.fullmatch(r"\d{1,5}(?:-\d{1,5})?|0x[0-9a-fA-F]{1,5}", a) or (raw_client and _port_of(a) is not None):
                if raw_client or (hostlike and prog not in _TYPED_IT_CLIENTS):
                    for p in _ports_of_list(a):
                        _hit(ctx, p, "raw", where + " (positional port)")
        prev_opt = a.startswith("-") and not eq and len(a) > 1 and not re.fullmatch(r"-\d+", a)
        k += 1


# ── Command analysis ──────────────────────────────────────────────────────────────────────────────────────────────────
def _analyse(ctx, text, where="cmd"):
    if ctx.depth > 6:
        if _OT_NUM.search(text):
            ctx.reasons.append(f"{where}: nesting too deep to analyse, with an OT port number")
        return
    ctx.depth += 1
    try:
        for m in _DEVNET.finditer(text):
            port = m.group(3)
            if _port_of(port) is not None:
                _hit(ctx, _port_of(port), "raw", where + f" /dev/{m.group(1)}")
            elif ("$" in port or "`" in port) and _OT_NUM.search(text):
                ctx.reasons.append(f"{where}: /dev/{m.group(1)} with a computed port and an OT port number")
        for inner in re.findall(r"`([^`]{1,100000})`", text):
            _analyse(ctx, inner, where + " `…`")
        try:
            cmds = _parse(text)
        except Refusal:
            if _OT_NUM.search(text):
                ctx.reasons.append(f"{where}: unbalanced quoting (not analysable) with an OT port number")
            return
        by_pipe = {}
        for c in cmds:
            by_pipe.setdefault(c.pipe, []).append(c)
        for stages in by_pipe.values():
            stage_text = " ".join(" ".join(c.words) for c in stages)
            for idx, c in enumerate(stages):
                _analyse_cmd(ctx, c, stages[:idx], stage_text, text, where)
    finally:
        ctx.depth -= 1


def _analyse_cmd(ctx, c, before, stmt_text, full_text, where):
    k, assigns = _peel(c.words, c.dyn)
    for a in assigns:
        for m in _KEYPORT.finditer(" " + a.split("=", 1)[0] + "=" + a.split("=", 1)[1]):
            _hit(ctx, int(m.group(1)), "raw", where + " (assignment)")
    if k >= len(c.words):
        return
    prog = _prog(c.words[k])
    args, dyn = c.words[k + 1:], c.dyn[k + 1:]
    w = f"{where}:{prog}"
    # find -exec … ; and eval / su -c / shells / interpreters: recurse on the code they run
    if prog == "eval":
        _analyse(ctx, " ".join(args), w)
        return
    if prog == "find":
        for j, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                tail = []
                for b in args[j + 1:]:
                    if b in (";", "+", "\\;"):
                        break
                    tail.append(b)
                _analyse(ctx, " ".join(_q(x) for x in tail), w + " -exec")
        return
    if prog in _SHELLS or prog in ("su", "runuser", "script"):
        script = None
        j = 0
        while j < len(args):
            a = args[j]
            if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                script = args[j + 1] if j + 1 < len(args) else ""
                break
            if a == "--command" or a == "-command":
                script = args[j + 1] if j + 1 < len(args) else ""
                break
            if not a.startswith("-") and prog in _SHELLS:
                break                                   # su / runuser / script: -c may follow the user (« su root -c »)
            j += 1
        if script is not None:
            _analyse(ctx, script, w + " -c")
        for body in c.heredocs:
            _analyse(ctx, body, w + " <<")
        reads_stdin = script is None and (j >= len(args) or args[j:j + 1] == ["-"]
                                          or any(x[:1] == "-" and x[:2] != "--" and "s" in x[1:] for x in args[:j]))
        if reads_stdin and before:
            _piped_source(ctx, before, "shell", w)
        if script is None and j < len(args):
            _generic(ctx, prog, args[j:], dyn[j:], w)   # bash file.sh 10.0.0.5 502
        _dynamic_check(ctx, args, dyn, full_text, w, prog)
        return
    m = _INTERPRETER.match(prog)
    if m:
        fam = re.sub(r"[\d.]+$", "", prog)
        flags = _CODE_FLAGS.get(fam, ("-c", "-e"))
        code = None
        rest = list(args)
        for j, a in enumerate(args):
            if a.lower() in flags or (fam == "perl" and re.fullmatch(r"-[a-zA-Z]*[eE]", a)) \
                    or (fam.startswith("python") and re.fullmatch(r"-[a-zA-Z]*c", a)):
                code = args[j + 1] if j + 1 < len(args) else ""
                rest = args[j + 2:]
                break
        if code is not None:
            _code_hits(ctx, code, w)
        for body in c.heredocs:
            _code_hits(ctx, body, w + " <<")
        if code is None and before and not [a for a in args if not a.startswith("-")][:1]:
            _piped_source(ctx, before, "code", w)
        _generic(ctx, prog, rest, dyn[-len(rest):] if rest else [], w)
        _dynamic_check(ctx, args, dyn, full_text, w, prog)
        return
    if prog in _TEXT_TOOLS:
        return
    if prog in _SCANNERS:
        if prog == "naabu":
            _naabu(ctx, args, w)
        return
    if prog == "zgrab2":
        _zgrab2(ctx, args, stmt_text, w)
        _dynamic_check(ctx, args, dyn, full_text, w, prog)
        return
    if prog == "nuclei" and not _nuclei_without_target(args, before, c, full_text):
        _nuclei(ctx, args, w)
    if prog in ("nc", "netcat") and _nc_tcp_connect_scan(args, before, c):
        _dynamic_check(ctx, args, dyn, full_text, w, prog)
        return                                   # TCP connect scan, zero I/O: port discovery without payload
    if prog in ("docker", "podman"):
        args = _drop_opt(args, {"-p", "--publish", "--expose"})
    if prog == "kubectl" and "port-forward" in args:
        for a in args:                                 # LOCAL:REMOTE or REMOTE — the remote port is the destination
            mm = re.fullmatch(r"(?:\d{1,5})?:?([\w-]{1,16})", a)
            if mm and not a.startswith("-") and _port_of(mm.group(1)) is not None and (":" in a or a.isdigit()):
                _hit(ctx, _port_of(mm.group(1)), "raw", w + " (port-forward)")
        return
    if prog in ("httpx", "nuclei", "katana", "tlsx") and before:
        for b in before:                               # targets fed on stdin by echo / printf / cat <<
            bk, _ = _peel(b.words, b.dyn)
            if bk < len(b.words) and _prog(b.words[bk]) in ("echo", "printf"):
                _generic(ctx, prog, b.words[bk + 1:], b.dyn[bk + 1:], w + " (stdin targets)")
    before_hits = len(ctx.hits)
    _generic(ctx, prog, args, dyn, w)
    if prog == "nuclei":                               # « -u h:102 -id siemens-s7-detect »: the template's own port
        allowed = _nuclei_identification_ports(args)
        if allowed:
            ctx.hits[before_hits:] = [h for h in ctx.hits[before_hits:] if h[0] not in allowed]
    _dynamic_check(ctx, args, dyn, full_text, w, prog)


# AN-12: nuclei forms that print / update / list and exit, and the options that give it targets.
_NUCLEI_INFO_FLAGS = frozenset(("-h", "-help", "--help", "-version", "--version", "-ut", "-update-templates", "-up",
                                "-update", "-tl", "-template-list", "-tgl", "-tag-list", "-td", "-template-display",
                                "-tv", "-templates-version", "-hc", "-health-check"))
_NUCLEI_TARGET_OPTS = frozenset(("-u", "-target", "--target", "-l", "-list", "--list", "-resume", "-uc", "-uncover",
                                 "-uq", "-uncover-query", "-ue", "-uncover-engine", "-config", "--config"))
_NUCLEI_TARGET_OPTS_1DASH = frozenset("-" + o.lstrip("-") for o in _NUCLEI_TARGET_OPTS)


def _nuclei_without_target(args, before, cmd, full_text):
    """An information / maintenance form (-h, -version, -ut, -tl…) with no target: no target option, nothing piped,
    no heredoc / here-string and no input redirection anywhere in the command (nuclei reads targets on stdin)."""
    keys = {a.split("=", 1)[0].lower() for a in args if a.startswith("-")}
    # R4-N2: nuclei (Go flag package) reads « --u » exactly as « -u »: a target option is recognised under both spellings
    if not keys & _NUCLEI_INFO_FLAGS or {"-" + k.lstrip("-") for k in keys} & _NUCLEI_TARGET_OPTS_1DASH:
        return False
    return not (before or cmd.heredocs or "<" in full_text.replace("<<<", "").replace("<<", ""))


def _nc_tcp_connect_scan(args, before, cmd):
    """OpenBSD nc (the Toolbox's nc / netcat) -z over TCP: connect then close, « without sending any data » (nc(1)).
    Not with -u (a UDP -z scan writes probe bytes), not with an exec / proxy / stdin feed (earlier pipeline stage,
    heredoc, here-string)."""
    flags = "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z46]+", a))
    if "z" not in flags or "u" in flags or before or cmd.heredocs:
        return False
    return not any(a in ("-e", "-c", "--exec", "--sh-exec", "-X", "-x", "--lua-exec") for a in args)


def _q(x):
    return "'" + x.replace("'", "'\\''") + "'" if re.search(r"[\s'\"\\;&|()<>$`]", x) else x


def _drop_opt(args, names):
    out, k = [], 0
    while k < len(args):
        key = args[k].split("=", 1)[0]
        if key in names:
            k += 1 if "=" in args[k] else 2
            continue
        out.append(args[k])
        k += 1
    return out


def _piped_source(ctx, before, kind, where):
    """« echo 'nc h 502' | bash », « printf 'import socket…' | python3 »: the text piped into a shell / interpreter."""
    decoded = False
    for b in before:
        bk, _ = _peel(b.words, b.dyn)
        if bk >= len(b.words):
            continue
        p = _prog(b.words[bk])
        if p in ("echo", "printf", "cat"):
            text = " ".join(b.words[bk + 1:]) + "\n" + "\n".join(b.heredocs)
            if kind == "shell":
                _analyse(ctx, text.replace("\\n", "\n"), where + " (piped)")
            else:
                _code_hits(ctx, text.replace("\\n", "\n"), where + " (piped)")
        elif _DECODERS.search(" ".join(b.words[bk:])) or p in ("base64", "xxd", "openssl", "uudecode", "gunzip"):
            decoded = True
    if decoded:
        joined = " ".join(" ".join(b.words) for b in before)
        if _OT_NUM.search(joined):
            ctx.reasons.append(f"{where}: decoded data piped into a {kind} with an OT port number (not analysable)")


_DYN = re.compile(r"[$`]")
_DYN_AUTHORITY = re.compile(r"://[^/\s?#]*[$`]")
_DYN_SCRIPT = re.compile(r"^\s*(?:\$\w+|\$\{[^}]*\}|\$\(.*\)|`.*`)\s*$|\$\(|`", re.S)


def _dynamic_check(ctx, args, dyn, full_text, where, prog=""):
    """A destination built at run time ($VAR, ${…}, $(…), `…`) cannot be analysed: refused when an OT port number appears
    anywhere in the command — but only when the run-time value sits in a NETWORK position (review W19 M2: « for id in
    100 101 102; do curl …/users/$id » puts it in a URL path, not a destination): a URL authority, a host:port argument,
    a port option, a positional argument of a raw socket client or of a non-HTTP program next to a host, or the whole
    script of a shell."""
    if not any(dyn) or not _OT_NUM.search(full_text):
        return
    raw_client = prog in _RAW_SOCKET_CLIENTS
    hostlike = any(_HOSTLIKE.match(x.strip("[],")) for x in args)
    for i, (a, d) in enumerate(zip(args, dyn)):
        if not d or not _DYN.search(a):
            continue
        prev = args[i - 1] if i else ""
        key = a.partition("=")[0]
        if prog in _SHELLS or prog in ("su", "runuser", "script", "eval"):
            hit = bool(_DYN_SCRIPT.search(a))
        elif _DYN_AUTHORITY.search(a):
            hit = True
        elif prev.lower() in _PORT_OPTS or key.lower() in _PORT_OPTS:
            hit = True
        elif re.search(r":[^/\s:]*[$`][^/\s]*$", a) and "://" not in a:
            hit = True                                 # host:$PORT
        elif prev in _PAYLOAD_OPTS or key in _PAYLOAD_OPTS:
            hit = False
        elif raw_client:
            hit = True
        else:
            hit = (not a.startswith("-") and hostlike and prog not in _TYPED_IT_CLIENTS
                   and "://" not in a and "/" not in a)
        if hit:
            ctx.reasons.append(f"{where}: run-time value ($…) in a network position, with an OT port number in the "
                               "command")
            return


def _not_reached(port, kind):
    """AN-12: a typed IT client on a shared IT port, or a TCP-only client on a UDP-only process port."""
    return (port in SHARED_IT_PORTS and kind in ("typed", "tcp")) or (port in UDP_ONLY_PORTS and kind == "tcp")


def analyse(command):
    """(refused: bool, details: [str]). Pure, no I/O."""
    if len(command or "") > MAX_ANALYSED_CHARS:   # bounded cost on every call (classify runs for every command)
        if _OT_NUM.search(command):
            return True, [f"command longer than {MAX_ANALYSED_CHARS} characters (not analysed) with an OT port number"]
        return False, []
    ctx = _Ctx()
    try:
        _analyse(ctx, command or "")
    except Exception as exc:  # noqa: BLE001 — the guard never crashes execute_command; unknown = not analysable
        if _OT_NUM.search(command or ""):
            return True, [f"not analysable ({type(exc).__name__}) with an OT port number"]
        return False, []
    details = list(ctx.reasons)
    for port, kind, where in ctx.hits:
        if _not_reached(port, kind):
            continue
        details.append(f"{where}: port {port} ({OT_PORTS[port]})")
    return bool(details), details


# ── run_workflow (review W19 m3) ──────────────────────────────────────────────────────────────────────────────────────
# The typed workflows (port_scan, vulnerability_scan, web_crawler, subdomain_discovery, ad_enumeration,
# kubernetes_audit) build their own commands and run them WITHOUT the execute_command check. Their destination
# parameters are checked here, on the REHYDRATED values (tools/workflows/list_workflows.py, after the privacy gateway).
_WF_PORT_KEYS = frozenset(("port", "ports"))


def _wf_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        yield str(value)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _wf_strings(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from _wf_strings(v)


def _top_ports_is_full(value):
    """True when BaseWorkflow.normalize_top_ports turns this top_ports value into « full » (anything above 1000); a
    value that is not a number is judged as a full scan too (never guessed smaller)."""
    try:
        return float(str(value).strip()) > 1000
    except ValueError:
        return True


def workflow_refusal(workflow, method, params):
    """A reason string when a workflow call would send bytes to an OT process port, else "". port_scan's explicit
    ports count too: its second step (httpx) sends an HTTP request to every port naabu found open."""
    ctx = _Ctx()
    for key, value in (params or {}).items():
        k = str(key).lower()
        for v in _wf_strings(value):
            if k in _WF_PORT_KEYS:
                for p in _ports_of_list(v.replace(" ", "")):
                    _hit(ctx, p, "typed", f"{workflow}.{k}")          # naabu + httpx: HTTP on the shared ports
                continue
            if k == "top_ports":
                # D5: above 1000 the workflow asks naabu for EVERY port (BaseWorkflow.normalize_top_ports -> « full »):
                # the same ports as ports=1-65535, judged the same. The top 100 / top 1000 lists hold no OT process
                # port but the shared 2222 / 20000 (measured on the Toolbox's naabu), which this check allows.
                if _top_ports_is_full(v):
                    for p in _ports_of_list("1-65535"):
                        _hit(ctx, p, "typed", f"{workflow}.{k}={v.strip()} (every port)")
                continue
            _url_hits(ctx, v, "curl", f"{workflow}.{k}")             # http(s) typed; another scheme is raw
            rest = _strip_urls(v).strip()
            m = _HOSTPORT_ARG.match(rest) if rest and "://" not in v else None
            if m and _port_of(m.group(2)) is not None:
                _hit(ctx, _port_of(m.group(2)), "typed", f"{workflow}.{k}")
    details = [f"{where}: port {port} ({OT_PORTS[port]})" for port, kind, where in ctx.hits
               if not (port in SHARED_IT_PORTS and kind in ("typed", "tcp"))]
    return "; ".join(details)


WORKFLOW_INSTEAD = (
    "A workflow toward an OT process port is refused like execute_command (port_scan probes the open ports with httpx; "
    "vulnerability_scan / web_crawler send HTTP to the URL's port). Port discovery: execute_command naabu -p <ports> "
    "(no service probe). Identification / reads: zgrab2 modbus|siemens|bacnet|fox, or darkmoon_ot_probe through the OT "
    "specialist on a declared lab. Remove the OT port from the workflow parameters to scan the IT ports."
)


class _Rule:
    """Same duck type as a compiled pattern for execution_guard.classify(): ``.search(command)`` → bool."""

    def search(self, command):
        return analyse(command)[0]


WHY = (
    "This command sends bytes to an industrial process protocol port (502 Modbus, 102 S7 / IEC 61850 MMS, 44818 / 2222 "
    "EtherNet/IP, 20000 DNP3, 2404 IEC 104, 47808 BACnet, 3671 KNX, 4840 OPC UA, 34962-34964 PROFINET, 13400 DoIP, "
    "29536 socketcand, 30490 SOME/IP, 15118 ISO 15118 SDP, 7400-7401 DDS/RTPS, 1911/4911 Niagara Fox) through a "
    "generic client (raw socket, interpreter, HTTP / TLS client, scanner probe, nuclei network template, zgrab2 dnp3), "
    "or its destination cannot be analysed and an OT port is named in it. Nothing proves such bytes are a read: a "
    "frame toward a PLC, an RTU or a controller can write, actuate, restart it or evict its master. Refused for every "
    "agent, on a lab target too. This is a code check on the command (structure: hosts, ports, URLs, nested shells, "
    "inline code), not a sandbox: the Toolbox still runs as root on the host network."
)
INSTEAD = (
    "WEB / API AGENT RUNNING NUCLEI: a run with no template selection, or with -as, -s info, or tags such as tech, "
    "detect, discovery, tcp, network, ics, also runs NETWORK templates that send bytes to Modbus 502 (modbus-detect, "
    "modicon-info). Keep your command and add -pt http (web templates only), e.g. "
    "nuclei -u <url> -tags tech,detect -pt http — or add -etags network. "
    "OTHERWISE, do not reach an OT process port yourself. (1) Identification only: zgrab2 modbus | siemens | bacnet | "
    "fox on the module's own port (measured read frames), nuclei -id siemens-s7-detect / allen-bradley-*-detect / "
    "niagara-fox-info-enum (S7 SZL identity, ENIP ListIdentity, Fox hello). (2) Port discovery: naabu -p <ports> "
    "(SYN/CONNECT, no service probe) or nc -z (TCP). (3) Device web UI / HMI: httpx, curl on the HTTP port. (4) Any "
    "other read (Modbus registers, S7 SZL, ENIP ListIdentity, BACnet ReadProperty, KNX search, OPC UA GetEndpoints) "
    "goes through darkmoon_ot_probe — catalogue reads, operator lab scope — held by the OT specialists: report the open "
    "OT port as an observation and let the orchestrator dispatch industrial-ics / building-automation / "
    "scada-industrial-data. DNP3 / IEC 104 sessions and every write stay out of scope. Record the exposure as attack "
    "surface, never as EXPLOITED."
)
RULE = ("ot-process-port", _Rule(), WHY, INSTEAD)

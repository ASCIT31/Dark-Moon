"""Target and operator-scope checks (Toolbox side; the MCP applies the same rules before it gets here).

A target is accepted only if it is a canonical unicast IP literal (no hostname: the MCP resolved it once and pinned
the address, so a DNS answer cannot change between the check and the connect), outside loopback, link-local,
multicast, unspecified, reserved, cloud metadata addresses and the addresses of THIS network namespace (the
Toolbox runs on the host network: its addresses are the host's), not the network / broadcast address of its scope
network, and inside one of the operator's scope networks.
"""

import ipaddress

# Cloud metadata / platform endpoints, refused even if a scope network contains them.
METADATA = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.169.123", "169.254.170.2", "169.254.170.23", "100.100.100.200", "168.63.129.16",
    "192.0.0.192", "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254"))
NAT64 = ipaddress.ip_network("64:ff9b::/96")
THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
MIN_PREFIX = {4: 16, 6: 48}
MAX_SCOPE_ENTRIES = 64
# W18 I1: a scope network must be private (RFC 1918 / ULA); a public address only as an explicit single host.
PRIVATE_LABS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


class PolicyError(ValueError):
    pass


def parse_scope(entries, allow_loopback=False):
    """Operator scope (list of CIDR / IP literals) -> tuple of networks. Any bad entry invalidates the whole scope."""
    if not isinstance(entries, (list, tuple)) or not entries or len(entries) > MAX_SCOPE_ENTRIES:
        raise PolicyError(f"scope must list 1-{MAX_SCOPE_ENTRIES} CIDR / IP literals")
    nets = []
    for e in entries:
        if not isinstance(e, str) or not e or e != e.strip() or "%" in e:
            raise PolicyError(f"scope entry {e!r} is not a CIDR / IP literal")
        try:
            net = ipaddress.ip_network(e, strict=True)
        except ValueError:
            raise PolicyError(f"scope entry {e!r} is not a canonical CIDR / IP literal (hostnames are not accepted)") \
                from None
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None:
            raise PolicyError(f"scope entry {e!r}: write IPv4 networks in IPv4 form")
        if net.prefixlen < MIN_PREFIX[net.version]:
            raise PolicyError(f"scope entry {e!r} is broader than /{MIN_PREFIX[net.version]}: declare the lab networks")
        if (net.is_loopback and not allow_loopback) or net.is_link_local or net.is_multicast or net.is_unspecified \
                or (net.is_reserved and not net.is_loopback):
            raise PolicyError(f"scope entry {e!r} is not a lab unicast network")
        if not net.is_loopback and net.num_addresses > 1 and not any(net.subnet_of(p) for p in PRIVATE_LABS
                                                                     if p.version == net.version):
            raise PolicyError(f"scope entry {e!r} covers public addresses: only RFC 1918 / ULA networks, or a public "
                              "address declared alone (/32, /128)")
        nets.append(net)
    return tuple(nets)


def local_addresses():
    """Addresses configured in this network namespace (IPv4 from /proc/net/fib_trie LOCAL routes, IPv6 from
    /proc/net/if_inet6). Unreadable -> the caller refuses (fail closed)."""
    addrs = set()
    with open("/proc/net/fib_trie", "r", encoding="ascii", errors="replace") as fh:
        last = None
        for line in fh:
            s = line.strip()
            if s.startswith("|--") or s.startswith("+--"):
                last = s.split()[1].split("/")[0]
            elif s.startswith("/32 host LOCAL") and last:
                addrs.add(ipaddress.ip_address(last))
    try:
        with open("/proc/net/if_inet6", "r", encoding="ascii") as fh:
            for line in fh:
                h = line.split()[0]
                addrs.add(ipaddress.ip_address(":".join(h[i:i + 4] for i in range(0, 32, 4))))
    except OSError:
        pass  # no IPv6 in this namespace
    return frozenset(addrs)


def check_ip(value, networks, allow_loopback=False, local=None):
    """-> ipaddress object, or PolicyError. ``local``: addresses of this namespace (None = read them now)."""
    if not isinstance(value, str) or not value or value != value.strip() or "%" in value:
        raise PolicyError("target must be an IP literal")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise PolicyError("target must be a canonical IP literal") from None
    if str(ip) != value:
        raise PolicyError("target is not in canonical form")
    if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped is not None or ip.sixtofour is not None
                                                  or ip.teredo is not None or ip in NAT64):
        raise PolicyError("IPv6 forms embedding an IPv4 address are refused (give the IPv4 address)")
    if isinstance(ip, ipaddress.IPv4Address) and ip in THIS_NETWORK:
        raise PolicyError("0.0.0.0/8 addresses are refused")
    if ip.is_loopback and not allow_loopback:
        raise PolicyError("loopback targets are refused")
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or (ip.is_reserved and not ip.is_loopback) \
            or str(ip) == "255.255.255.255":
        raise PolicyError("target is not a unicast device address (link-local / multicast / reserved)")
    if ip in METADATA:
        raise PolicyError("cloud metadata / platform addresses are refused")
    if local is None:
        try:
            local = local_addresses()
        except OSError:
            raise PolicyError("the addresses of this network namespace could not be read (refusing)") from None
    if ip in local and not (allow_loopback and ip.is_loopback):
        raise PolicyError("the Toolbox's own addresses are refused")
    inside = [n for n in networks if ip in n]
    if not inside:
        raise PolicyError("target is outside the operator's lab scope")
    for n in inside:
        if n.num_addresses > 2 and ip in (n.network_address, n.broadcast_address):
            raise PolicyError("network / broadcast address of a scope network refused")
    return ip


def check_port(protocol, port, derogations, standard, reserved):
    """W18 F1: ``port`` must be the protocol's standard port or one of the operator's derogations for THAT protocol;
    never a reserved (DNP3 / IEC 104) port. ``derogations``: {protocol: [ports]} as passed by the MCP."""
    if not isinstance(derogations, dict) or any(
            k not in standard or not isinstance(v, list) or any(
                not isinstance(x, int) or isinstance(x, bool) or not 1 <= x <= 65535 for x in v)
            for k, v in derogations.items()):
        raise PolicyError("port derogations malformed")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise PolicyError("port must be an integer 1-65535")
    if port in reserved:
        raise PolicyError(f"port {port} is reserved (DNP3 / IEC 104 sessions can evict the real master)")
    if port not in set(standard[protocol]) | set(derogations.get(protocol, ())):
        raise PolicyError(f"port {port} is not allowed for {protocol} (standard or operator derogation only)")
    return port

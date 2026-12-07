"""CCSDS space packets and ARINC 429 word logs."""
import re
import struct
from collections import Counter

from .core import Refused


# ════════════════════════════════════════════════ ccsds ═══════════════════════════════════════════════════════
KNOWN_MAGICS = ((b"\x1f\x8b", "gzip"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"\x7fELF", "ELF"),
                (b"\x89PNG", "PNG"), (b"%PDF", "PDF"), (b"\xd4\xc3\xb2\xa1", "pcap"), (b"\xa1\xb2\xc3\xd4", "pcap"),
                (b"\x4d\x3c\xb2\xa1", "pcap"), (b"\xa1\xb2\x3c\x4d", "pcap"), (b"\x0a\x0d\x0d\x0a", "pcapng"),
                (b"7z\xbc\xaf", "7z"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"),
                (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"MZ", "PE/DOS"), (b"SQLite format 3", "SQLite"),
                (b"OggS", "Ogg"), (b"RIFF", "RIFF"), (b"<?xml", "XML"), (b"\xef\xbb\xbf", "UTF-8 text"),
                (b"\xca\xfe\xba\xbe", "Mach-O/class"), (b"\xcf\xfa\xed\xfe", "Mach-O"), (b"\x04\x22\x4d\x18", "lz4"),
                (b"-----BEGIN", "PEM"), (b"{", "JSON"), (b"#!", "script"), (b"\xe9", "ESP32 image"))


def analyse_ccsds(rep, b):
    for magic, name in KNOWN_MAGICS:
        if b.startswith(magic):
            raise Refused(f"input starts with a {name} signature: not raw CCSDS space packets")
    if len(b) > 262 and b[257:262] == b"ustar":
        raise Refused("input is a tar archive: not raw CCSDS space packets")
    off, pkts, apids, types, gaps, last_seq, sec = 0, 0, Counter(), Counter(), 0, {}, 0
    while off + 6 <= len(b) and pkts < 1_000_000:
        w0, w1, plen = struct.unpack(">HHH", b[off:off + 6])
        if (w0 >> 13) & 7 != 0:
            break
        total = plen + 7
        if off + total > len(b):
            break
        apid = w0 & 0x7FF
        seq = w1 & 0x3FFF
        if apid in last_seq and apid != 0x7FF and seq != (last_seq[apid] + 1) & 0x3FFF:
            gaps += 1
        last_seq[apid] = seq
        if len(apids) < 2048 or apid in apids:
            apids[apid] += 1
        types["TC" if (w0 >> 12) & 1 else "TM"] += 1
        sec += (w0 >> 11) & 1
        pkts += 1
        off += total
    if pkts < 2:
        raise Refused("fewer than 2 consecutive length-coherent CCSDS packets: a single header cannot be told apart "
                      "from arbitrary data")
    rep.level = "heuristic"
    rep.summary = {"packets": pkts, "bytes_parsed": off, "trailing_bytes": len(b) - off,
                   "types": dict(types), "apids": {f"0x{a:03X}": n for a, n in apids.most_common(50)},
                   "apid_count": len(apids), "with_secondary_header": sec, "sequence_gaps": gaps,
                   "note": "unframed space packets recognised by length coherence; no SDLS / transfer-frame decode"}
    if off < len(b):
        rep.truncated = True
        rep.error(f"{len(b) - off} trailing byte(s) do not form a coherent packet (truncated or not CCSDS)")
    if types.get("TC"):
        rep.observe("telecommands", "info", "Telecommand packets present",
                    "TC packets travel as raw space packets in this artefact; their authentication (SDLS) is not "
                    "visible at this layer.", {"tc_packets": types["TC"]})


# ════════════════════════════════════════════════ ARINC 429 word log ══════════════════════════════════════════
_A429_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0[xX])?([0-9A-Fa-f]{8})(?![0-9A-Za-z])")
_A429_BIN = re.compile(r"(?<![01])([01]{32})(?![01])")
_A429_TS = re.compile(r"^\s*\(?(\d{1,12}(?:\.\d{1,9})?)\)?[\s,;]")


def _rev8(x):
    return int(f"{x & 0xFF:08b}"[::-1], 2)


def analyse_arinc429(rep, data):
    text = data.decode("latin-1")
    labels, sdis, ssms, parity_bad = Counter(), Counter(), Counter(), Counter()
    first, last = {}, {}
    words = lines = unparsed = 0
    for line in text.splitlines()[:2_000_000]:
        if not line.strip() or line.lstrip().startswith(("#", "//")):
            continue
        lines += 1
        if len(line) > 512:
            unparsed += 1
            continue
        tm = _A429_TS.match(line)
        rest = line[tm.end():] if tm else line
        found = [int(m.group(1), 16) for m in _A429_HEX.finditer(rest)][:16]
        if not found:
            found = [int(m.group(1), 2) for m in _A429_BIN.finditer(rest)][:16]
        if not found:
            unparsed += 1
            continue
        for w in found:
            words += 1
            lab = f"{_rev8(w):03o}"                    # bits 1-8, transmitted MSB first
            if lab in labels or len(labels) < 256:
                labels[lab] += 1
                if tm:
                    t = float(tm.group(1))
                    first.setdefault(lab, t)
                    last[lab] = t
            sdis[(w >> 8) & 3] += 1
            ssms[(w >> 29) & 3] += 1
            if bin(w).count("1") % 2 == 0:
                parity_bad[lab] += 1
    if not words:
        raise Refused("no ARINC 429 word recognised (expected 32-bit words as 8 hex digits or 32 binary digits)")
    rep.level = "decoded"
    top = []
    for lab, n in labels.most_common(60):
        e = {"label_octal": lab, "words": n}
        if n > 1 and lab in first and last[lab] > first[lab]:
            e["rate_hz"] = round((n - 1) / (last[lab] - first[lab]), 3)
        top.append(e)
    rep.summary = {"words": words, "lines": lines, "unparsed_lines": unparsed, "labels": top,
                   "unique_labels": len(labels), "sdi": {str(k): v for k, v in sorted(sdis.items())},
                   "ssm": {f"{k:02b}": v for k, v in sorted(ssms.items())},
                   "parity_errors": sum(parity_bad.values()),
                   "bit_order": "label = bits 1-8 reversed (wire order, most significant bit first)",
                   "note": "SSM meaning depends on the label encoding (BNR / BCD / discrete): reported raw"}
    if unparsed:
        rep.error(f"{unparsed} line(s) without an ARINC 429 word")
    if parity_bad:
        rep.observe("a429-parity-errors", "low", "ARINC 429 words with bad (even) parity",
                    "Odd parity is mandatory: bad words come from a faulty transmitter, bus noise or a capture / "
                    "injection tool.", {"labels": dict(parity_bad.most_common(20)),
                                        "count": sum(parity_bad.values())})
    rep.observe("a429-no-source-authentication", "info", "ARINC 429 has no source authentication",
                "A simplex bus with one transmitter and no integrity beyond parity: any device wired as transmitter "
                "is trusted by every receiver (the security lies in physical / architecture segregation).",
                {"unique_labels": len(labels)})
    if "377" in labels:
        rep.observe("a429-equipment-id", "info", "Equipment identification label (377) present",
                    "Label 377 identifies the transmitting equipment type.", {"words": labels["377"]})

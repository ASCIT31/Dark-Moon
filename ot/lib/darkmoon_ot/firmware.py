"""Firmware images: ELF headers (+ pyelftools), ESP32 app images / flash dumps and generic blobs.
Secrets are reported by name and length, keys by fingerprint: never by value."""
import binascii
import datetime as dt
import hashlib
import io
import re
import struct
from collections import Counter

from .core import _txt, Refused
from .certificates import _b64, cert_facts, split_pem, x509


# ════════════════════════════════════════════════ elf ═════════════════════════════════════════════════════════
_ELF_MACHINE = {0x28: "ARM", 0xB7: "AArch64", 0x08: "MIPS", 0xF3: "RISC-V", 0x03: "x86", 0x3E: "x86-64",
                0x14: "PowerPC", 0x15: "PowerPC64", 0x02: "SPARC", 0x5E: "Xtensa", 0x53: "AVR", 0x69: "MSP430",
                0x2A: "SuperH", 0xA4: "Hexagon", 0x0B: "RS6000", 0xDC: "Z80"}
_ELF_OSABI = {0: "SysV", 3: "Linux", 9: "FreeBSD", 0xFF: "standalone"}


def analyse_elf(rep, b):
    if b[:4] != b"\x7fELF":
        raise Refused("not an ELF file (bad magic)")
    if len(b) < 16:
        raise Refused(f"ELF e_ident truncated ({len(b)} bytes, need >= 16)")
    if b[4] not in (1, 2) or b[5] not in (1, 2):
        raise Refused("invalid ELF class / endianness")
    is64 = b[4] == 2
    if len(b) < (64 if is64 else 52):
        raise Refused(f"truncated ELF header (ELF{64 if is64 else 32} needs {64 if is64 else 52} bytes)")
    e = "<" if b[5] == 1 else ">"
    e_type, e_machine, _ver = struct.unpack(e + "HHI", b[16:24])
    if is64:
        e_entry, e_phoff, e_shoff = struct.unpack(e + "QQQ", b[24:48])
        e_phentsize, e_phnum, _shentsize, e_shnum = struct.unpack(e + "HHHH", b[54:62])
    else:
        e_entry, e_phoff, e_shoff = struct.unpack(e + "III", b[24:36])
        e_phentsize, e_phnum, _shentsize, e_shnum = struct.unpack(e + "HHHH", b[42:50])
    typ = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(e_type, e_type)
    segs, interp, gnu_stack, relro, rwx, dynamic = [], False, None, False, 0, False
    minsz = 56 if is64 else 32
    if e_phnum and e_phentsize >= minsz:
        for k in range(min(e_phnum, 256)):
            o = e_phoff + k * e_phentsize
            if o + minsz > len(b):
                rep.error("program header table truncated")
                break
            if is64:
                p_type, p_flags = struct.unpack(e + "II", b[o:o + 8])
            else:
                p_type = struct.unpack(e + "I", b[o:o + 4])[0]
                p_flags = struct.unpack(e + "I", b[o + 24:o + 28])[0]
            if p_type == 3:
                interp = True
            elif p_type == 2:
                dynamic = True
            elif p_type == 0x6474E551:
                gnu_stack = bool(p_flags & 1)
            elif p_type == 0x6474E552:
                relro = True
            elif p_type == 1 and (p_flags & 3) == 3:
                rwx += 1
            segs.append(p_type)
    rep.level = "decoded"
    rep.summary = {"class": "ELF64" if is64 else "ELF32", "endianness": "little" if b[5] == 1 else "big",
                   "machine": _ELF_MACHINE.get(e_machine, f"0x{e_machine:x}"), "os_abi": _ELF_OSABI.get(b[7], b[7]),
                   "type": typ, "entry": hex(e_entry), "program_headers": e_phnum, "section_headers": e_shnum,
                   "interpreter": interp, "dynamic": dynamic, "gnu_stack_executable": gnu_stack, "gnu_relro": relro,
                   "rwx_load_segments": rwx, "size": len(b),
                   "note": "header-level decode (architecture, layout, hardening flags); not a disassembly"}
    hosted = interp or dynamic or b[7] == 3
    rep.summary["decoder"] = "builtin"
    ef = _elf_pyelftools(rep, b)
    if ef:
        rep.summary["decoder"] = "pyelftools"
        rep.summary.update(ef)
        if hosted and ef["symbol_tables"] and not ef["stack_protector"]:
            rep.observe("no-stack-canary", "low", "No stack protector symbol (__stack_chk_fail)",
                        "The binary does not reference the stack-smashing protector: stack overflows are not "
                        "detected at return.", {"needed": ef["needed"][:10]})
        if hosted and relro and ef["dynamic_section"] and not ef["bind_now"]:
            rep.observe("partial-relro", "low", "Partial RELRO (no BIND_NOW)",
                        "The GOT stays writable after start-up (lazy binding).", {})
        if ef["rpath"] or ef["runpath"]:
            rep.observe("rpath", "low", "RPATH / RUNPATH set", "Library search paths embedded in the binary; a "
                        "writable entry allows library hijacking.", {"rpath": ef["rpath"], "runpath": ef["runpath"]})
    if rwx:
        rep.observe("rwx-segment", "medium", "Writable and executable LOAD segment",
                    "A segment is mapped RWX: injected code needs no W^X bypass.", {"segments": rwx})
    if gnu_stack:
        rep.observe("exec-stack", "medium", "Executable stack (PT_GNU_STACK with X)",
                    "NX is disabled for the stack.", {})
    if hosted and typ == "EXEC":
        rep.observe("no-pie", "low", "Position-dependent executable (no PIE)",
                    "Fixed load address: ASLR does not apply to the main image.", {})
    if hosted and typ in ("EXEC", "DYN") and not relro:
        rep.observe("no-relro", "low", "No RELRO segment", "GOT / dynamic sections stay writable.", {})


def _elf_pyelftools(rep, b):
    """Section / dynamic / symbol facts with pyelftools (maintained, pure Python) when importable. None otherwise."""
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.dynamic import DynamicSection
        from elftools.elf.sections import SymbolTableSection
    except Exception:  # noqa: BLE001
        return None
    try:
        ef = ELFFile(io.BytesIO(b))
        names, needed, rpath, runpath, bind_now, canary, fortify, nsym, symtab = [], [], [], [], False, False, set(), 0, False
        dyn_seen, sym_tables = False, 0
        for k, sec in enumerate(ef.iter_sections()):
            if k >= 512:
                break
            names.append(_txt(sec.name, 40))
            if isinstance(sec, DynamicSection):
                dyn_seen = True
                for j, tag in enumerate(sec.iter_tags()):
                    if j >= 4096:
                        break
                    t = tag.entry.d_tag
                    if t == "DT_NEEDED":
                        needed.append(_txt(tag.needed, 64))
                    elif t == "DT_RPATH":
                        rpath.append(_txt(tag.rpath, 120))
                    elif t == "DT_RUNPATH":
                        runpath.append(_txt(tag.runpath, 120))
                    elif t == "DT_BIND_NOW" or (t == "DT_FLAGS" and tag.entry.d_val & 0x8) or \
                            (t == "DT_FLAGS_1" and tag.entry.d_val & 0x1):
                        bind_now = True
            elif isinstance(sec, SymbolTableSection):
                sym_tables += 1
                symtab = symtab or sec.name == ".symtab"
                for j, sym in enumerate(sec.iter_symbols()):
                    if nsym >= 200_000:
                        break
                    nsym += 1
                    n = sym.name
                    if n == "__stack_chk_fail" or n == "__stack_chk_guard":
                        canary = True
                    elif n.startswith("__") and n.endswith("_chk") and len(fortify) < 40:
                        fortify.add(_txt(n, 40))
        return {"sections": names[:60], "section_count": len(names), "needed": needed[:40], "rpath": rpath[:5],
                "runpath": runpath[:5], "bind_now": bind_now, "stack_protector": canary,
                "fortify_functions": sorted(fortify), "stripped": not symtab, "symbols_scanned": nsym,
                "dynamic_section": dyn_seen, "symbol_tables": sym_tables}
    except Exception as exc:  # noqa: BLE001 — malformed ELF: header facts stay valid
        rep.error(f"pyelftools could not read the sections ({type(exc).__name__}); header-level decode only")
        return None


# ════════════════════════════════════════════════ esp32 ═══════════════════════════════════════════════════════
ESP_CHIPS = {0: "ESP32", 2: "ESP32-S2", 5: "ESP32-C3", 9: "ESP32-S3", 12: "ESP32-C2", 13: "ESP32-C6", 16: "ESP32-H2",
             18: "ESP32-P4", 20: "ESP32-C61", 23: "ESP32-C5"}
PART_TYPES = {0: "app", 1: "data"}
PART_APP = {0x00: "factory", 0x20: "test", **{0x10 + k: f"ota_{k}" for k in range(16)}}
PART_DATA = {0x00: "ota", 0x01: "phy", 0x02: "nvs", 0x03: "coredump", 0x04: "nvs_keys", 0x05: "efuse",
             0x06: "undefined", 0x80: "esphttpd", 0x81: "fat", 0x82: "spiffs", 0x83: "littlefs"}
VERSION_HINTS = [(rb"mbed TLS ([0-9.]{1,16})", "mbedtls"), (rb"esp-idf: v?([0-9][0-9A-Za-z.\-]{0,30})", "esp-idf"),
                 (rb"\bv(\d{1,2}\.\d{1,2}\.\d{1,3})-\d{1,5}-g[0-9a-f]{4,40}", "esp-idf (git describe)"),
                 (rb"lwIP/([0-9.]{1,16})", "lwip"), (rb"OpenSSL ([0-9.]{1,16}[a-z]?)", "openssl"),
                 (rb"ArduinoJson ?v?([0-9.]{1,16})", "arduinojson"),
                 (rb"OpenEVSE[ _-]?(?:WiFi )?(?:v|version )?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", "openevse-wifi")]
_VTOKEN = re.compile(rb"(?<=\x00)v?\d{1,2}\.\d{1,2}\.\d{1,3}(?:-[A-Za-z0-9.]{1,20})?(?=\x00)")
_URL = re.compile(rb"(?:https?|mqtts?|wss?|coaps?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,120}")
_SECRET_KEYS = (b"pass", b"pwd", b"secret", b"apikey", b"api_key", b"authkey", b"auth_key", b"token", b"psk")
_SECRET_TAIL = re.compile(rb"([A-Za-z0-9_]{0,24})[ \t]{0,4}[=:][ \t]{0,4}\"?([^\s\"\x00&;,'<>]{1,128})")
_WORD = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789_")


def secret_fields(b, cap=500, budget=50_000):
    """Secret-like `name=value` / `name: value` fields: literal find() per keyword + an anchored, bounded tail
    match (linear). Returns (Counter{(name, value_length)}, budget_exhausted); the value itself is never kept."""
    low, found, seen = b.lower(), Counter(), set()
    for kw in _SECRET_KEYS:
        i = low.find(kw)
        while i >= 0 and len(seen) < cap and budget > 0:
            budget -= 1
            j = i
            while j > 0 and i - j < 24 and low[j - 1] in _WORD:
                j -= 1
            prefix = low[j:i]
            m = _SECRET_TAIL.match(b, i + len(kw))
            if m and (not prefix or prefix.endswith(b"_")) and j not in seen:
                seen.add(j)
                found[(_txt(b[j:m.end(1)], 40).lower(), len(m.group(2)))] += 1
            i = low.find(kw, i + 1)
    return found, budget <= 0


def secret_like_fields(rep, b):
    """secret_fields() as report rows (name, value length, occurrences); a scan cut by its budget is flagged."""
    secrets, exhausted = secret_fields(b)
    if exhausted:
        rep.truncated = True
        rep.error("secret-field scan budget exhausted: not every keyword occurrence was examined")
    return [{"name": n, "value_length": ln, "occurrences": c} for (n, ln), c in secrets.most_common(30)]


def pem_material(b):
    """PEM blocks of a binary image (NUL bytes read as line breaks) -> (complete blocks per label, headers per
    label, private keys by fingerprint only, certificate DERs)."""
    complete, headers, keys, certs = Counter(), Counter(), [], []
    for label, body, enc in split_pem(b.replace(b"\0", b"\n")):
        headers[label] += 1
        if body:
            complete[label] += 1
            d = _b64(body)
            if "PRIVATE KEY" in label and d:
                keys.append({"label": label, "encrypted": enc, "sha256_prefix": hashlib.sha256(d).hexdigest()[:16]})
            elif label == "CERTIFICATE" and d:
                certs.append(d)
    return complete, headers, keys, certs


def version_components(b, table):
    """{component: versions seen} from (regex, name) pairs, at most 50 matches per pattern."""
    comps = {}
    for rx, name in table:
        for k, m in enumerate(re.finditer(rx, b)):
            if k >= 50:
                break
            comps.setdefault(name, set()).add(_txt(m.group(1), 32))
    return comps


def observe_embedded_secrets(rep, keys, fields):
    """Rules shared by esp32 and blob: private keys (fingerprint) and secret-like fields (name + length)."""
    for k in keys:
        rep.observe("private-key-present", "high", "Private key embedded in the firmware",
                    "A complete PEM private key block is present; reported by fingerprint only.", k)
    if fields:
        rep.observe("secret-like-fields", "high", "Secret-like configuration values embedded",
                    "Fields named like passwords / keys / tokens are followed by a value. Name and length only; "
                    "confirm they are real credentials, not placeholders.", {"fields": fields[:20]})


_UPDATE = re.compile(rb"\b(esp_https_ota|esp_ota_begin|Update\.begin|CONFIG_SECURE_SIGNED_APPS_\w{1,40}|"
                     rb"CONFIG_SECURE_BOOT\w{0,40}|CONFIG_FLASH_ENCRYPTION\w{0,40})\b")
_IFACE = re.compile(rb"(?<![A-Za-z0-9_./-])(/api/[a-z_]{1,32}|/status|/config|/settings|/ws|/update|/rapi|/login|/logout)"
                    rb"(?![A-Za-z0-9_.])|\b(mqtt|MQTT|telnet|ocpp1\.6|ocpp2\.0\.1|OCPP|RAPI)\b")


def _xor_fold(seg):
    """XOR of all bytes in O(n): fold the integer in halves (zero padding does not change the XOR)."""
    n = 1
    while n < len(seg):
        n *= 2
    x = int.from_bytes(bytes(seg).ljust(n, b"\0"), "little")
    while n > 1:
        n //= 2
        x = (x >> (8 * n)) ^ (x & ((1 << (8 * n)) - 1))
    return x


def esp32_header(b, base=0):
    """ESP32 app image header + segment walk. Integrity facts only (checksum, appended SHA-256): they do NOT
    prove authenticity, which needs a Secure Boot signature verified with the vendor key."""
    if len(b) < base + 0x18 or b[base] != 0xE9:
        return None
    nseg, chip = b[base + 1], struct.unpack("<H", b[base + 12:base + 14])[0]
    h = {"offset": base, "segments": nseg, "chip_id": ESP_CHIPS.get(chip, chip), "hash_appended": bool(b[base + 23]),
         "entry": hex(struct.unpack("<I", b[base + 4:base + 8])[0])}
    i = b.find(struct.pack("<I", 0xABCD5432), base, base + 4096)
    if i >= 0 and i + 144 <= len(b):
        d = b[i:i + 256]
        txt = lambda x: _txt(x.split(b"\0")[0], 32)  # noqa: E731
        h["app_descriptor"] = {"secure_version": struct.unpack("<I", d[4:8])[0], "version": txt(d[16:48]),
                               "project": txt(d[48:80]), "time": txt(d[80:96]), "date": txt(d[96:112]),
                               "idf_version": txt(d[112:144])}
        if h["app_descriptor"]["project"] == "arduino-lib-builder":
            h["app_descriptor_note"] = ("esp_app_desc_t of an Arduino-based build: it describes the framework build, "
                                        "NOT the application release")
    off, csum = base + 24, 0xEF
    try:
        if nseg > 16:
            raise ValueError
        for _ in range(nseg):
            _addr, ln = struct.unpack("<II", b[off:off + 8])
            if off + 8 + ln > len(b):
                raise ValueError
            csum ^= _xor_fold(b[off + 8:off + 8 + ln])
            off += 8 + ln
        off += 15 - ((off - base) % 16)
        h["checksum_valid"] = b[off] == csum
        end = off + 1
        if h["hash_appended"]:
            h["image_sha256_valid"] = hashlib.sha256(b[base:end]).digest() == b[end:end + 32]
            end += 32
        sig = base + ((end - base + 4095) // 4096) * 4096
        h["secure_boot_v2_signature_block"] = len(b) >= sig + 4 and b[sig] == 0xE7 and b[sig + 1] == 0x02
        h["image_end"] = end
        h["integrity_note"] = ("checksum / appended SHA-256 prove integrity only; authenticity needs a signature "
                               "verified with the vendor key")
    except (struct.error, ValueError, IndexError):
        h["segments_note"] = "segment table inconsistent with the file size (truncated or not an app image)"
    return h


def esp32_partitions(b):
    for base in (0x8000, 0x9000, 0):
        if len(b) >= base + 32 and b[base:base + 2] == b"\xaa\x50":
            parts = []
            for k in range(96):
                e = b[base + 32 * k:base + 32 * k + 32]
                if len(e) < 32 or e[:2] != b"\xaa\x50":
                    break
                typ, sub = e[2], e[3]
                o, sz = struct.unpack("<II", e[4:12])
                parts.append({"label": _txt(e[12:28].split(b"\0")[0], 16), "type": PART_TYPES.get(typ, typ),
                              "subtype": (PART_APP if typ == 0 else PART_DATA).get(sub, sub), "offset": hex(o),
                              "size": sz, "encrypted": bool(struct.unpack("<I", e[28:32])[0] & 1)})
            return base, parts
    return None, []


def analyse_esp32(rep, b):
    hdr = esp32_header(b)
    pbase, parts = esp32_partitions(b)
    app = None
    if hdr is None and parts:
        for p in parts:
            o = int(p["offset"], 16)
            if p["type"] == "app" and o < len(b) and b[o:o + 1] == b"\xe9":
                app = esp32_header(b, o)
                break
        boot = esp32_header(b, 0x1000) if len(b) > 0x1000 and b[0x1000] == 0xE9 else None
    else:
        boot = None
    if hdr is None and not parts:
        raise Refused("not an ESP32 image (no 0xE9 app header at offset 0, no partition table at 0x8000)")
    s = {"format": "esp32-app-image" if hdr else "esp32-flash-dump", "size": len(b),
         "image": hdr or app, "bootloader": boot, "partition_table_offset": hex(pbase) if pbase is not None else None,
         "partitions": parts}
    comps = version_components(b, VERSION_HINTS)
    s["components"] = [{"name": k, "versions_seen": sorted(v)[:5], "evidence": "version string"} for k, v in comps.items()]
    s["version_token_candidates"] = sorted({_txt(m.group(0), 32) for _, m in zip(range(2000), _VTOKEN.finditer(b))})[:10]
    complete, headers, keys, certs = pem_material(b)
    s["pem_blocks_complete"] = dict(complete)
    s["pem_header_strings_without_body"] = {k: v - complete.get(k, 0) for k, v in headers.items() if v > complete.get(k, 0)}
    s["private_key_material_present"] = bool(keys)
    if s["pem_header_strings_without_body"] and not keys:
        s["pem_note"] = "PEM header strings without a body are parser constants of a TLS library, not keys"
    if x509 is not None and certs:
        now = dt.datetime.now(dt.timezone.utc)
        facts = []
        for d in certs[:10]:
            try:
                facts.append(cert_facts(x509.load_der_x509_certificate(d), now))
            except Exception:  # noqa: BLE001
                facts.append({"error": "undecodable certificate"})
        s["embedded_certificates"] = facts
    urls = sorted({_txt(m.group(0), 120) for _, m in zip(range(2000), _URL.finditer(b))})
    s["urls"] = urls[:40]
    s["ocpp_endpoints"] = [u for u in urls if "ocpp" in u.lower()][:10]
    s["mqtt_endpoints"] = [u for u in urls if u.lower().startswith("mqtt")][:10]
    s["secret_like_fields"] = secret_like_fields(rep, b)
    s["update_mechanism_hints"] = sorted({_txt(m.group(1), 60) for _, m in zip(range(200), _UPDATE.finditer(b))})[:20]
    s["interface_string_hints"] = sorted({_txt(m.group(1) or m.group(2), 32) for _, m in zip(range(2000), _IFACE.finditer(b))})[:30]
    s["limits"] = ("static evidence only: a version string is not a proven vulnerability, a string is not a running "
                   "interface; checksum / hash = integrity, not authenticity; values of secrets are never printed")
    rep.level = "decoded" if (hdr or app) else "metadata"
    rep.summary = s
    img = hdr or app
    observe_embedded_secrets(rep, keys, s["secret_like_fields"])
    clear = [u for u in urls if u.lower().startswith(("http://", "ws://", "mqtt://", "coap://"))]
    if clear:
        rep.observe("cleartext-endpoints", "medium", "Cleartext endpoints embedded",
                    "http / ws / mqtt / coap URLs without TLS: credentials or commands exchanged with them travel in "
                    "clear.", {"urls": clear[:20]})
    if img and "checksum_valid" in img:
        if not img["checksum_valid"] or img.get("image_sha256_valid") is False:
            rep.observe("integrity-mismatch", "low", "Image checksum / SHA-256 does not match",
                        "The image is corrupt or was modified after build (integrity, not authenticity).",
                        {"checksum_valid": img["checksum_valid"], "image_sha256_valid": img.get("image_sha256_valid")})
        if not img["secure_boot_v2_signature_block"]:
            rep.observe("no-secure-boot-signature", "low", "No Secure Boot v2 signature block after the image",
                        "No signature block was found at the next 4 KiB boundary: the image is likely unsigned "
                        "(Secure Boot v1 / eFuse state are not visible in a file).", {"image_end": img.get("image_end")})
    elif img:
        rep.error(img.get("segments_note", "segment walk failed"))
    if parts and not any(p["subtype"] == "nvs_keys" for p in parts) and any(p["subtype"] == "nvs" for p in parts):
        rep.observe("no-nvs-keys", "low", "No nvs_keys partition",
                    "NVS (where Wi-Fi / MQTT / OCPP credentials usually live) is probably not encrypted.",
                    {"partitions": [p["label"] for p in parts]})
    if parts and not any(p["encrypted"] for p in parts):
        rep.observe("no-encrypted-partition", "info", "No partition flagged encrypted",
                    "Flash encryption state is an eFuse setting; the table only shows the per-partition flag.", {})


# ════════════════════════════════════════════════ blob (generic firmware) ═════════════════════════════════════
# Signature scan (binwalk-like, literal find() per signature, bounded), filesystem superblocks, components, URLs,
# secret-like fields (name + length), PEM / DER material, signature / verified-boot hints, entropy profile.
BLOB_SIGS = (
    (b"\x27\x05\x19\x56", "uImage (U-Boot legacy image)"), (b"HDR0", "TRX (Broadcom firmware)"),
    (b"ANDROID!", "Android boot image"), (b"\xd0\x0d\xfe\xed", "Flattened device tree / FIT image"),
    (b"hsqs", "SquashFS (little endian)"), (b"sqsh", "SquashFS (big endian)"),
    (b"\x45\x3d\xcd\x28", "CramFS"), (b"\x28\xcd\x3d\x45", "CramFS (big endian)"),
    (b"\x85\x19\x03\x20", "JFFS2 node (little endian)"), (b"\x19\x85\x20\x03", "JFFS2 node (big endian)"),
    (b"UBI#", "UBI erase counter header"), (b"\x31\x18\x10\x06", "UBIFS node"), (b"-rom1fs-", "romfs"),
    (b"070701", "CPIO (newc)"), (b"070702", "CPIO (crc)"), (b"\x1f\x8b\x08", "gzip stream"),
    (b"\xfd7zXZ\x00", "xz stream"), (b"\x5d\x00\x00\x80\x00", "LZMA stream"), (b"\x28\xb5\x2f\xfd", "zstd frame"),
    (b"BZh91AY&SY", "bzip2 stream"), (b"\x89LZO\x00", "LZO stream"), (b"\x04\x22\x4d\x18", "LZ4 frame"),
    (b"PK\x03\x04", "ZIP entry"), (b"7z\xbc\xaf\x27\x1c", "7-zip archive"), (b"\x7fELF", "ELF"),
    (b"AVB0", "Android Verified Boot vbmeta"), (b"-----BEGIN", "PEM block"),
    (b"-----BEGIN PGP SIGNATURE", "PGP signature"), (b"\xe9", None), (b"MZ\x90\x00", "PE executable"),
    (b"CD001", "ISO 9660"), (b"OpenWrt", "OpenWrt string"), (b"Linux version ", "Linux kernel version string"),
    (b"U-Boot ", "U-Boot version string"), (b"bootcmd=", "U-Boot environment"), (b"\x1b\x4c\x75\x61", "Lua bytecode"),
)
BLOB_SIG_CAP = 64
BLOB_COMPONENTS = VERSION_HINTS + [
    (rb"BusyBox v(\d{1,2}\.\d{1,2}(?:\.\d{1,3})?)", "busybox"),
    (rb"Linux version (\d{1,2}\.\d{1,3}\.\d{1,3}[0-9A-Za-z.\-+]{0,30})", "linux"),
    (rb"U-Boot (\d{4}\.\d{2}(?:[0-9A-Za-z.\-]{0,20}))", "u-boot"), (rb"dropbear_(\d{4}\.\d{1,3})", "dropbear"),
    (rb"Dropbear sshd v?(\d{4}\.\d{1,3})", "dropbear"), (rb"OpenSSH_(\d{1,2}\.\d{1,2}(?:p\d{1,2})?)", "openssh"),
    (rb"lighttpd/(\d{1,2}\.\d{1,2}\.\d{1,3})", "lighttpd"), (rb"mosquitto(?: version)? (\d{1,2}\.\d{1,2}\.\d{1,3})",
                                                               "mosquitto"),
    (rb"Zephyr(?: OS)? (?:version |v)?(\d{1,2}\.\d{1,2}\.\d{1,3})", "zephyr"),
    (rb"FreeRTOS Kernel V(\d{1,2}\.\d{1,2}\.\d{1,3})", "freertos"), (rb"ThreadX[^0-9]{0,12}(\d\.\d{1,2}(?:\.\d{1,3})?)",
                                                                       "threadx"),
    (rb"uClibc[- ](\d{1,2}\.\d{1,2}\.\d{1,3})", "uclibc"), (rb"GLIBC_(\d\.\d{1,2})", "glibc (symbol version)"),
    (rb"libcurl/(\d{1,2}\.\d{1,3}\.\d{1,3})", "libcurl"), (rb"wolfSSL[ _v]{0,3}(\d\.\d{1,2}\.\d{1,3})", "wolfssl"),
    (rb"nginx/(\d{1,2}\.\d{1,3}\.\d{1,3})", "nginx"), (rb"Boa/(\d\.\d{1,2}\.\d{1,3})", "boa"),
    (rb"GoAhead[- ]Webs?(?:erver)?[/ ]?(\d\.\d(?:\.\d)?)", "goahead"), (rb"dnsmasq-(\d\.\d{1,3})", "dnsmasq"),
    (rb"OpenWrt (\d{2}\.\d{2}(?:\.\d{1,2})?)", "openwrt"), (rb"MicroOcpp[ /v]{0,3}(\d\.\d{1,2}\.\d{1,3})", "microocpp"),
    (rb"EVerest[ /v]{0,3}(\d{4}\.\d{1,2}\.\d{1,2})", "everest")]
_BLOB_UPDATE = re.compile(rb"\b(swupdate|rauc|mender|fwupd|sysupgrade|opkg|esp_https_ota|Update\.begin|"
                          rb"mcuboot|MCUboot|imgtool|tuf_|uptane|hab_auth_img|verified boot|fit_image_verify|"
                          rb"CONFIG_FIT_SIGNATURE|signature@?[0-9a-z]{0,4}|rsa,sha256|ecdsa,sha256)\b")
_SHADOW = re.compile(rb"(?m)^([a-z_][a-z0-9_-]{0,31}):(\$[0-9a-z]{1,2}\$|[A-Za-z0-9./]{13}:|:)")
_BLOB_IFACE = re.compile(rb"\b(telnetd|dropbear|sshd|httpd|lighttpd|uhttpd|mini_httpd|goahead|boa|tftpd|ftpd|"
                         rb"snmpd|upnpd|miniupnpd|mosquitto|modbus|bacnet|ocpp|telnet)\b")
_DER_CERT = re.compile(rb"\x30\x82[\x01-\x3f][\x00-\xff]\x30\x82")


def _entropy_profile(b, block=65536, cap_blocks=1024):
    """Shannon entropy per block (bits/byte). Linear; at most cap_blocks blocks sampled evenly."""
    import math
    n = max(1, (len(b) + block - 1) // block)
    step = max(1, n // cap_blocks)
    out = []
    for k in range(0, n, step):
        seg = b[k * block:(k + 1) * block]
        if not seg:
            break
        c = Counter(seg)
        ln = len(seg)
        out.append(round(-sum(v / ln * math.log2(v / ln) for v in c.values()), 3))
    return out


def _squashfs_facts(b, off):
    if off + 96 > len(b):
        return None
    e = "<" if b[off:off + 4] == b"hsqs" else ">"
    try:
        inodes, mkfs, bsize, frags, comp, blog, flags, ids, vmaj, vmin = struct.unpack(e + "IIIIHHHHHH", b[off + 4:off + 32])
        used = struct.unpack(e + "Q", b[off + 40:off + 48])[0]
    except struct.error:
        return None
    if vmaj not in (2, 3, 4) or bsize & (bsize - 1) or not 4096 <= bsize <= 1 << 20:
        return None
    return {"offset": off, "version": f"{vmaj}.{vmin}", "inodes": inodes, "block_size": bsize,
            "compression": {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}.get(comp, comp),
            "bytes_used": used, "mkfs_time": mkfs}


def _uimage_facts(b, off):
    if off + 64 > len(b):
        return None
    try:
        hcrc, ts, size, load, ep, _, os_, arch, typ, comp = struct.unpack(">IIIIIIBBBB", b[off + 4:off + 32])
    except struct.error:
        return None
    hdr = bytearray(b[off:off + 64])
    hdr[4:8] = b"\0\0\0\0"
    return {"offset": off, "name": _txt(b[off + 32:off + 64].split(b"\0")[0], 32), "size": size,
            "timestamp": ts, "header_crc_valid": binascii.crc32(bytes(hdr)) & 0xFFFFFFFF == hcrc,
            "os": {5: "Linux", 17: "U-Boot", 0: "invalid"}.get(os_, os_),
            "arch": {2: "ARM", 5: "MIPS", 3: "x86", 22: "AArch64", 26: "RISC-V"}.get(arch, arch),
            "type": {1: "standalone", 2: "kernel", 3: "ramdisk", 4: "multi", 5: "firmware", 6: "script",
                     7: "filesystem", 8: "flat_dt"}.get(typ, typ),
            "compression": {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}.get(comp, comp)}


def analyse_blob(rep, b):
    if len(b) < 16:
        raise Refused("input too short for a firmware image (< 16 bytes)")
    sigs, fs, images = {}, [], []
    for magic, name in BLOB_SIGS:
        if name is None:
            continue
        offs, i = [], b.find(magic)
        while i >= 0 and len(offs) < BLOB_SIG_CAP:
            offs.append(i)
            i = b.find(magic, i + 1)
        if offs:
            sigs[name] = {"count": len(offs) if len(offs) < BLOB_SIG_CAP else f">={BLOB_SIG_CAP}",
                          "first_offsets": [hex(o) for o in offs[:8]]}
            if magic in (b"hsqs", b"sqsh"):
                for o in offs[:16]:
                    f = _squashfs_facts(b, o)
                    if f:
                        fs.append(dict(f, type="squashfs"))
            elif magic == b"\x27\x05\x19\x56":
                for o in offs[:16]:
                    f = _uimage_facts(b, o)
                    if f and f["header_crc_valid"]:
                        images.append(f)
    if len(b) > 1080 + 2 and b[1080:1082] == b"\x53\xef":
        fs.append({"type": "ext2/3/4", "offset": 0})
    for k in ("CramFS", "JFFS2 node (little endian)", "JFFS2 node (big endian)", "UBI erase counter header",
              "UBIFS node", "romfs", "ISO 9660"):
        if k in sigs:
            fs.append({"type": k, "offset": sigs[k]["first_offsets"][0]})
    esp = b[:1] == b"\xe9" and esp32_header(b) is not None and esp32_header(b).get("checksum_valid") is not None
    s = {"size": len(b), "signatures": sigs, "filesystems": fs[:20], "uimage_headers": images[:10],
         "elf_headers": sigs.get("ELF", {}).get("count", 0), "esp32_image_at_0": bool(esp)}
    comps = version_components(b, BLOB_COMPONENTS)
    s["components"] = [{"name": k, "versions_seen": sorted(v)[:5], "evidence": "version string"}
                       for k, v in sorted(comps.items())]
    complete, _headers, keys, certs = pem_material(b)
    der = []
    for _, m in zip(range(200), _DER_CERT.finditer(b)):
        ln = struct.unpack(">H", b[m.start() + 2:m.start() + 4])[0] + 4
        if m.start() + ln <= len(b):
            der.append(bytes(b[m.start():m.start() + ln]))
    s["pem_blocks_complete"] = dict(complete)
    s["private_key_material_present"] = bool(keys)
    facts = []
    if x509 is not None:
        now = dt.datetime.now(dt.timezone.utc)
        seen = set()
        for d in (certs + der)[:60]:
            h = hashlib.sha256(d).hexdigest()
            if h in seen or len(facts) >= 20:
                continue
            seen.add(h)
            try:
                facts.append(cert_facts(x509.load_der_x509_certificate(d), now))
            except Exception:  # noqa: BLE001
                continue
    s["embedded_certificates"] = facts
    s["der_certificate_candidates"] = len(der)
    urls = sorted({_txt(m.group(0), 120) for _, m in zip(range(4000), _URL.finditer(b))})
    s["urls"] = urls[:60]
    s["secret_like_fields"] = secret_like_fields(rep, b)
    shadow = Counter()
    for _, m in zip(range(500), _SHADOW.finditer(b)):
        h = m.group(2)
        shadow[{b"$1$": "md5crypt", b"$5$": "sha256crypt", b"$6$": "sha512crypt", b"$y$": "yescrypt",
                b"$2a$": "bcrypt", b"$2b$": "bcrypt", b":": "empty password"}.get(h, "DES crypt" if h.endswith(b":")
                                                                               else "other")] += 1
    s["password_hash_entries"] = dict(shadow)
    s["update_and_signature_hints"] = sorted({_txt(m.group(1), 40) for _, m in zip(range(500),
                                                                                    _BLOB_UPDATE.finditer(b))})[:30]
    s["service_hints"] = sorted({_txt(m.group(1), 20) for _, m in zip(range(4000), _BLOB_IFACE.finditer(b))})[:30]
    ent = _entropy_profile(b)
    s["entropy"] = {"blocks": len(ent), "block_size": 65536, "max": max(ent) if ent else None,
                    "high_entropy_share": round(sum(1 for x in ent if x > 7.5) / len(ent), 3) if ent else None}
    s["limits"] = ("static scan of an unextracted image: signatures can be false positives, compressed / encrypted "
                   "content is not unpacked (use the firmware specialist for extraction); secrets by name and "
                   "length only")
    rep.level = "heuristic" if not (fs or images or sigs.get("ELF")) else "metadata"
    rep.summary = s
    if esp:
        rep.error("an ESP32 app image starts at offset 0: kind esp32 decodes it further")
    observe_embedded_secrets(rep, keys, s["secret_like_fields"])
    if shadow:
        sev = "high" if shadow.get("empty password") or shadow.get("DES crypt") or shadow.get("md5crypt") else "medium"
        rep.observe("password-hashes", sev, "Account password entries embedded (shadow / passwd)",
                    "Hard-coded account entries ship in the image (hash type only; empty / DES / MD5 are weak).",
                    {"hash_types": dict(shadow)})
    clear = [u for u in urls if u.lower().startswith(("http://", "ws://", "mqtt://", "coap://", "ftp://"))]
    if clear:
        rep.observe("cleartext-endpoints", "medium", "Cleartext endpoints embedded",
                    "http / ws / mqtt / coap / ftp URLs without TLS: what is exchanged with them travels in clear.",
                    {"urls": clear[:20]})
    risky = [x for x in s["service_hints"] if x in ("telnetd", "telnet", "tftpd", "ftpd", "upnpd", "miniupnpd")]
    if risky:
        rep.observe("legacy-services", "medium", "Legacy cleartext / discovery services present",
                    "telnet / tftp / ftp / UPnP daemons are present in the image (whether they run is not shown "
                    "by a static scan).", {"services": risky})
    sig_hints = [h for h in s["update_and_signature_hints"] if any(t in h.lower() for t in (
        "sign", "verif", "avb", "hab", "mcuboot", "imgtool", "rsa,", "ecdsa,", "tuf", "uptane"))]
    if not sig_hints and "Android Verified Boot vbmeta" not in sigs and "PGP signature" not in sigs:
        rep.observe("no-signature-evidence", "low", "No firmware signature / verified-boot evidence found",
                    "No vbmeta, FIT signature node, MCUboot / HAB / PGP marker: the image is likely not "
                    "authenticated by the bootloader (absence in a static scan is « not observed »).", {})
    if facts:
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
        exp = [f for f in facts if f.get("not_after", "9999") < now_iso]
        if exp:
            rep.observe("expired-embedded-certificates", "low", "Expired certificates embedded",
                        "Embedded certificates are past notAfter (trust anchors / client certificates).",
                        {"count": len(exp)})

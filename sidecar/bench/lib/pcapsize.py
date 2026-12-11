"""Handshake bytes on the wire from a pcap (S4 packet Do 2). Stdlib only.

    python3 pcapsize.py FILE.pcap --port 9443 [--json OUT]

Reads a classic libpcap file (Ethernet or Linux cooked v1/v2), reassembles each
TCP connection to PORT per direction (in sequence order, retransmissions
dropped), and splits the bytes into TLS records. Per connection it reports:

  c2s_handshake / s2c_handshake   TLS record bytes (5-byte headers included)
                                  before the first application record carrying
                                  ONE byte of app data. The bench's ping
                                  protocol makes the first app record in each
                                  direction exactly 1 byte (inner length 1+1+16
                                  = 18), and no TLS 1.3 handshake record is
                                  that short (EncryptedExtensions >= 19,
                                  Finished(SHA-384) = 69), so this boundary is
                                  exact for the bench, not for general traffic.
  client_hello, server_hello      plaintext record lengths
  c2s_encrypted, s2c_encrypted    the encrypted handshake flights: server
                                  EncryptedExtensions+Certificate(+chain)+
                                  CertificateVerify+Finished; client
                                  Certificate+CertificateVerify+Finished under
                                  mTLS, or Finished only
  ccs                             ChangeCipherSpec records (compat mode)
  key_shares                      ClientHello key_share entries (group, length)
                                  and the ServerHello's, cross-checked with
                                  RFC 10024 (ICD F1) for the hybrid groups
  frames_*, wire_*                every frame of the connection (SYN to FIN),
                                  and its bytes including Ethernet/IP/TCP headers
  c2s_gaps / s2c_gaps             holes in the captured sequence space. Bytes after
                                  a hole are not used (they would shift every later
                                  record); the connection counts as incomplete.
Exit 0 only when every connection is complete (no hole, the 1-byte app record seen
both ways) and every key share check is ok (a server share with no matching client
share, or no server share at all, is not ok).
"""
from __future__ import annotations

import argparse
import json
import statistics
import struct
import sys

GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
          0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
          0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
# RFC 10024 key share sizes (ICD F1): client, server
F1 = {"X25519MLKEM768": (1216, 1120), "SecP384r1MLKEM1024": (1665, 1665)}
CLASSICAL = {"secp256r1": (65, 65), "secp384r1": (97, 97), "x25519": (32, 32)}
# FIPS 203 encapsulation key / ciphertext sizes (pure ML-KEM groups)
MLKEM = {"MLKEM512": (800, 768), "MLKEM768": (1184, 1088), "MLKEM1024": (1568, 1568)}


def frames(path: str):
    with open(path, "rb") as f:
        hdr = f.read(24)
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            e = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            e = ">"
        else:
            raise SystemExit("not a classic pcap file (pcapng is not read)")
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        link = struct.unpack(e + "I", hdr[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            sec, frac, incl, orig = struct.unpack(e + "IIII", ph)
            data = f.read(incl)
            yield sec + frac / (1e9 if nano else 1e6), link, data, orig


def ip_payload(link: int, d: bytes):
    if link == 1:  # Ethernet
        off, et = 14, struct.unpack("!H", d[12:14])[0]
        while et == 0x8100:
            et = struct.unpack("!H", d[off + 2:off + 4])[0]
            off += 4
    elif link == 113:  # Linux cooked v1
        off, et = 16, struct.unpack("!H", d[14:16])[0]
    elif link == 276:  # Linux cooked v2
        off, et = 20, struct.unpack("!H", d[0:2])[0]
    else:
        raise SystemExit(f"unsupported link type {link}")
    return et, d[off:]


def parse_tcp(link: int, d: bytes):
    et, ip = ip_payload(link, d)
    if et == 0x0800:
        ihl = (ip[0] & 15) * 4
        if ip[9] != 6:
            return None
        total = struct.unpack("!H", ip[2:4])[0]
        src, dst, tcp = ip[12:16], ip[16:20], ip[ihl:total]
    elif et == 0x86DD:
        if ip[6] != 6:
            return None
        plen = struct.unpack("!H", ip[4:6])[0]
        src, dst, tcp = ip[8:24], ip[24:40], ip[40:40 + plen]
    else:
        return None
    sport, dport, seq = struct.unpack("!HHI", tcp[:8])
    flags = tcp[13]
    doff = (tcp[12] >> 4) * 4
    return src, sport, dst, dport, seq, flags, tcp[doff:]


def records(stream: bytes):
    i = 0
    while i + 5 <= len(stream):
        typ, ver, ln = struct.unpack("!BHH", stream[i:i + 5])
        if i + 5 + ln > len(stream):
            yield typ, ln, None  # truncated (capture ended)
            return
        yield typ, ln, stream[i + 5:i + 5 + ln]
        i += 5 + ln


def key_shares(body: bytes, client: bool):
    """key_share entries from a ClientHello / ServerHello handshake message."""
    if not body or body[0] not in (1, 2):
        return []
    p = 4 + 2 + 32  # hs header, legacy_version, random
    sid = body[p]
    p += 1 + sid
    if client:
        cs = struct.unpack("!H", body[p:p + 2])[0]
        p += 2 + cs
        cm = body[p]
        p += 1 + cm
    else:
        p += 2 + 1  # cipher suite, compression
    ext_end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    out = []
    while p + 4 <= ext_end:
        et, el = struct.unpack("!HH", body[p:p + 4])
        ed = body[p + 4:p + 4 + el]
        if et == 51:
            if client:
                q = 2
                while q + 4 <= len(ed):
                    g, kl = struct.unpack("!HH", ed[q:q + 4])
                    out.append((GROUPS.get(g, hex(g)), kl))
                    q += 4 + kl
            elif len(ed) >= 4:
                g, kl = struct.unpack("!HH", ed[:4])
                out.append((GROUPS.get(g, hex(g)), kl))
        p += 4 + el
    return out


def reassemble(segs: dict, isn: int) -> tuple[bytes, int]:
    """In-order bytes of one direction from {seq: payload}, and the number of holes (missing
    sequence ranges). Bytes after a hole are NOT appended: a hole shifts every later TLS record,
    so the stream stops at the first one and the caller marks the connection incomplete."""
    buf, gaps = bytearray(), 0
    for seq in sorted(segs, key=lambda s: (s - isn) & 0xFFFFFFFF):
        off = (seq - isn) & 0xFFFFFFFF
        pl = segs[seq]
        if off + len(pl) <= len(buf):
            continue  # retransmission
        if off > len(buf):
            gaps += 1
            continue
        buf += pl[len(buf) - off:]
    return bytes(buf), gaps


def analyse(path: str, port: int) -> dict:
    conns: dict = {}
    for ts, link, d, orig in frames(path):
        t = parse_tcp(link, d)
        if not t:
            continue
        src, sport, dst, dport, seq, flags, pl = t
        if port not in (sport, dport):
            continue
        c2s = dport == port
        key = (src, sport, dst, dport) if c2s else (dst, dport, src, sport)
        c = conns.setdefault(key, {"start": ts, "segs": {True: {}, False: {}}, "isn": {},
                                   "frames": {True: 0, False: 0}, "wire": {True: 0, False: 0}, "syn": False})
        c["frames"][c2s] += 1
        c["wire"][c2s] += orig
        if flags & 0x02:  # SYN
            c["isn"][c2s] = seq + 1
            if c2s:
                c["syn"] = True
        if pl:
            c["segs"][c2s].setdefault(seq, pl)
    out = []
    for key, c in sorted(conns.items(), key=lambda kv: kv[1]["start"]):
        if not c["syn"] or len(c["isn"]) < 2:
            continue  # connection started before the capture
        row = {}
        for c2s in (True, False):
            buf, gaps = reassemble(c["segs"][c2s], c["isn"][c2s])
            hs = enc = ccs = hello = 0
            shares, app_seen, first_app = [], False, None
            for typ, ln, body in records(bytes(buf)):
                if typ == 23 and ln == 18:
                    app_seen = True
                    break
                hs += 5 + ln
                if typ == 22 and not hello:
                    hello = 5 + ln
                    shares = key_shares(body or b"", client=c2s)
                elif typ == 20:
                    ccs += 5 + ln
                elif typ == 23:
                    enc += 5 + ln
            if gaps:
                app_seen = False  # records after a hole are misaligned: never a complete handshake
            d = "c2s" if c2s else "s2c"
            row.update({f"{d}_gaps": gaps, f"{d}_handshake": hs, f"{d}_encrypted": enc, f"{d}_ccs": ccs,
                        ("client_hello" if c2s else "server_hello"): hello,
                        ("client_key_shares" if c2s else "server_key_share"): shares,
                        f"{d}_app_boundary_found": app_seen,
                        f"frames_{d}": c["frames"][c2s], f"wire_{d}": c["wire"][c2s]})
        out.append(row)
    return summarise(out)


def summarise(rows: list) -> dict:
    if not rows:
        return {"connections": 0, "check": verdict({"connections": 0})}
    num = [k for k, v in rows[0].items() if isinstance(v, int) and not isinstance(v, bool)]
    summ = {"connections": len(rows),
            "complete": sum(1 for r in rows if r["c2s_app_boundary_found"] and r["s2c_app_boundary_found"]),
            "gaps": sum(r["c2s_gaps"] + r["s2c_gaps"] for r in rows)}
    for k in num:
        vals = [r[k] for r in rows]
        summ[k] = {"median": statistics.median(vals), "min": min(vals), "max": max(vals)}
    cks = {json.dumps(r["client_key_shares"]) for r in rows}
    sks = {json.dumps(r["server_key_share"]) for r in rows}
    summ["client_key_shares"] = [json.loads(x) for x in sorted(cks)]
    summ["server_key_share"] = [json.loads(x) for x in sorted(sks)]
    checks = []
    for sk in summ["server_key_share"]:
        for g, ln in sk:
            ref = F1.get(g) or MLKEM.get(g) or CLASSICAL.get(g)
            if not ref:
                checks.append({"group": g, "server": ln, "check": "no reference size", "ok": False})
                continue
            cl = [l for cs in summ["client_key_shares"] for gg, l in cs if gg == g]
            checks.append({"group": g, "client": cl, "server": ln, "expected": list(ref),
                           "source": ("RFC 10024 (ICD F1)" if g in F1 else "FIPS 203" if g in MLKEM
                                      else "SEC1 uncompressed point / RFC 7748"),
                           "ok": ln == ref[1] and bool(cl) and all(x == ref[0] for x in cl)})
    if not checks:  # no ServerHello key share seen at all: nothing was cross-checked
        checks.append({"group": None, "check": "no server key share in the capture", "ok": False})
    summ["key_share_check"] = checks
    summ["check"] = verdict(summ)
    summ["per_connection"] = rows
    return summ


def verdict(summ: dict) -> dict:
    """The one pass/fail of a capture: run.sh and report.py read this, never a bare number."""
    probs = []
    n = summ.get("connections", 0)
    if n == 0:
        probs.append("no connection captured")
    if summ.get("complete", 0) != n:
        probs.append(f"{n - summ.get('complete', 0)} of {n} connections incomplete")
    if summ.get("gaps"):
        probs.append(f"{summ['gaps']} hole(s) in the captured streams")
    probs += [f"key share check failed: {c}" for c in summ.get("key_share_check", []) if c.get("ok") is not True]
    return {"ok": not probs, "problems": probs}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    res = analyse(a.pcap, a.port)
    txt = json.dumps(res, indent=1)
    if a.json:
        open(a.json, "w").write(txt + "\n")
    short = {k: v for k, v in res.items() if k != "per_connection"}
    print(json.dumps(short))
    sys.exit(0 if res["check"]["ok"] else 1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Checks Undertow's protocol parsers against Wireshark's.

usage: compare_wireshark.py UNDERTOW CAPTURE_OR_FOLDER...  [--part I/N] [--show N]

For every capture, both programs list the TLS fingerprints, server names, DNS questions and HTTP
requests they see. The report says how many of Wireshark's findings Undertow has too, and how many
of Undertow's findings Wireshark lacks.
"""
import argparse
import collections
import concurrent.futures as cf
import json
import os
import pathlib
import subprocess
import tempfile

FIELDS = ["tls.handshake.ja3", "tls.handshake.ja3s", "tls.handshake.ja4", "tls.handshake.extensions_server_name",
          "dns.qry.name", "http.request.method", "http.request.uri", "http.response.code", "x509ce.dNSName"]
NAMES = dict(zip(FIELDS, ["ja3", "ja3s", "ja4", "sni", "dns", "method", "uri", "status", None]))


def ja4(v):
    """Wireshark 4.2 follows a draft of JA4: QUIC was 'u', and an empty list was still hashed."""
    return ("q" + v[1:] if v[0] == "u" else v).replace("e3b0c44298fc", "000000000000")


def wireshark(path):
    cmd = ["tshark", "-n", "-r", str(path), "-o", "tcp.reassemble_out_of_order:TRUE", "-T", "fields",
           "-E", "separator=\x01", "-E", "aggregator=\x02",
           "-Y", "tls.handshake || dns || mdns || llmnr || http"]
    for f in FIELDS:
        cmd += ["-e", f]
    r = subprocess.run(cmd, capture_output=True, timeout=120)
    out = set()
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        for f, v in zip(FIELDS, line.split("\x01")):
            for x in filter(None, v.split("\x02")):
                if NAMES[f] == "ja4":
                    x = ja4(x)
                if NAMES[f]:
                    out.add((NAMES[f], x.lower() if f in ("dns.qry.name", FIELDS[3]) else x))
    return out


def undertow(binary, path):
    with tempfile.NamedTemporaryFile() as t:
        r = subprocess.run([binary, "analyze", "-q", "--threads", "1", "-o", t.name, str(path)], capture_output=True, timeout=120)
        if r.returncode:
            raise RuntimeError(r.stderr.decode()[-300:])
        out = set()
        for line in open(t.name):
            e = json.loads(line)
            ty = e["event_type"]
            b = e.get(ty, {})
            if ty == "tls":
                out |= {(k, b[k]) for k in ("ja3", "ja3s", "ja4", "sni") if b.get(k)}
            elif ty == "dns":
                out.add(("dns", b["query"] or "<root>"))
            elif ty == "http":
                out |= {(k, b[k]) for k in ("method", "uri") if b[k]}
                if b["status"]:
                    out.add(("status", str(b["status"])))
        return out


def one(a):
    binary, path = a
    try:
        return path, wireshark(path), undertow(binary, path), None
    except Exception as e:
        return path, set(), set(), str(e)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("paths", nargs="+", type=pathlib.Path)
    p.add_argument("--part", default="0/1")
    p.add_argument("--show", type=int, default=0)
    a = p.parse_args()
    files = sorted(f for q in a.paths for f in ([q] if q.is_file() else q.rglob("*")) if f.suffix in (".pcap", ".pcapng", ".cap"))
    i, n = map(int, a.part.split("/"))
    files = files[i::n]
    both, missing, extra = (collections.Counter() for _ in range(3))
    shown = 0
    with cf.ThreadPoolExecutor(os.cpu_count()) as ex:
        for path, w, u, err in ex.map(one, [(a.binary, f) for f in files]):
            if err:
                print("FAILED", path, err)
                continue
            for k, _ in w & u:
                both[k] += 1
            for k, _ in w - u:
                missing[k] += 1
            for k, _ in u - w:
                extra[k] += 1
            if w ^ u and shown < a.show:
                shown += 1
                print(f"{path}\n   only wireshark: {sorted(w - u)[:4]}\n   only undertow:  {sorted(u - w)[:4]}")
    print(f"{len(files)} captures\n{'':8}{'both':>8}{'missing':>9}{'extra':>7}{'agreement':>11}")
    for k in ("ja3", "ja3s", "ja4", "sni", "dns", "method", "uri", "status"):
        t = both[k] + missing[k] + extra[k]
        print(f"{k:8}{both[k]:8}{missing[k]:9}{extra[k]:7}{both[k] / t if t else 1:11.2%}")


main()

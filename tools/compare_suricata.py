#!/usr/bin/env python3
"""Runs Suricata and Undertow on the same captures with the same rules, and compares what fires.

usage: compare_suricata.py UNDERTOW SURICATA_VERIFY/tests [--part I/N] [--show N] [--only TEXT]

The captures and rules come from github.com/OISF/suricata-verify, the project's own test suite.
Rules that either program refuses to load are left out. What remains must fire in both or in
neither, for every pair of rule and capture.
"""
import argparse
import collections
import concurrent.futures as cf
import json
import os
import pathlib
import re
import shlex
import subprocess
import tempfile

SID = re.compile(r"\bsid\s*:\s*(\d+)")


def find_capture(d):
    y = d / "test.yaml"
    if y.exists():
        m = re.search(r"^pcap:\s*(\S+)", y.read_text(errors="replace"), re.M)
        if m and (d / m[1]).is_file():
            return d / m[1]
    c = sorted(p for p in d.iterdir() if p.suffix in (".pcap", ".pcapng"))
    return c[0] if len(c) == 1 else None


def version(s):
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


INSTALLED = version(subprocess.run(["suricata", "-V"], capture_output=True, text=True).stdout)


def supported(d):
    """Whether the test is meant for the installed version of Suricata."""
    y = (d / "test.yaml").read_text(errors="replace") if (d / "test.yaml").exists() else ""
    lo = re.search(r"min-version:\s*([\d.]+)", y)
    hi = re.search(r"lt-version:\s*([\d.]+)", y)
    return (not lo or INSTALLED >= version(lo[1])) and (not hi or INSTALLED < version(hi[1]))


def test_args(d):
    """Command-line options the test gives Suricata, or None if they make it an inline (IPS) test."""
    y = (d / "test.yaml").read_text(errors="replace") if (d / "test.yaml").exists() else ""
    m = re.search(r"^args:\s*\n((?:\s*-.*\n?)+)", y, re.M)
    args = [a.strip().strip("'\"") for a in re.findall(r"^\s*-\s*(.+)$", m[1], re.M)] if m else []
    if any(x in a for a in args for x in ("simulate-ips", "-ips", "--set=", "-policy")):
        return None
    return [w for a in args for w in shlex.split(a)]


def settings(args):
    """Undertow settings that match the options given to Suricata."""
    toml = ['checksums = "ignore"', f"midstream = {str('stream.midstream=true' in args).lower()}"]
    for a in args:
        if m := re.match(r"app-layer\.protocols\.http\.libhtp\.default-config\.(request|response)-body-limit=(\d+)(kb|mb)?", a):
            n = int(m[2]) * {"kb": 1024, "mb": 1 << 20, None: 1}[m[3]]
            toml.append(f"http_{m[1]}_body_limit = {n}")
    vars = [f'{m[1]} = "{m[2]}"' for a in args if (m := re.match(r"vars\.(?:address|port)-groups\.(\w+)=(.+)", a))]
    return "\n".join(toml + (["[vars]"] + vars if vars else [])) + "\n"


def expected(d):
    """What the test suite says about each rule: True if it must alert, False if it must not."""
    y = (d / "test.yaml").read_text(errors="replace") if (d / "test.yaml").exists() else ""
    out = {}
    for f in re.split(r"\n\s*- filter:", y)[1:]:
        if "requires:" in f or not re.search(r"event_type:\s*alert\b", f):
            continue
        sid, count = re.search(r"alert\.signature_id:\s*(\d+)", f), re.search(r"count:\s*(\d+)", f)
        if sid and count and len(re.findall(r"^\s+\S+:", f.split("match:")[-1], re.M)) == 2:
            out[sid[1]] = int(count[1]) > 0
    return out


def one(a):
    binary, d = a
    cap = find_capture(d)
    args = test_args(d)
    if not supported(d) or args is None:
        return d, "skip"
    text = "\n".join(p.read_text(errors="replace") for p in sorted(d.glob("*.rules")))
    if not cap or not text.strip():
        return d, None
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        rules = t / "all.rules"
        rules.write_text(text)
        (t / "c.toml").write_text(settings(args))
        listing = subprocess.run([binary, "rules", "--all", str(rules)], capture_output=True, text=True).stdout
        refused = set(re.findall(r"sid (\d+):", listing))
        lines = re.sub(r"\\\n", "", text).splitlines()
        lines = [l for l in lines if (m := SID.search(l)) and not l.lstrip().startswith("#")]
        usable = [l for l in lines if SID.search(l)[1] not in refused]
        why = [l.split(": ", 2)[2] for l in listing.splitlines() if ": sid " in l]
        if not usable:
            return d, (0, len(lines), why, set(), set(), "")
        rules.write_text("\n".join(usable) + "\n")
        s = subprocess.run(["suricata", "-r", str(cap), "-S", str(rules), "-l", str(t), "-k", "none", "--runmode", "single", *args],
                           capture_output=True, text=True, timeout=100)
        if s.returncode < 0:
            return d, "crash"
        if s.returncode or not (t / "eve.json").exists():
            raise RuntimeError("Suricata failed: " + (s.stdout + s.stderr)[-300:])
        log = s.stdout + s.stderr
        bad = {m[1] for l in log.splitlines() if "error parsing signature" in l and (m := SID.search(l))}
        theirs = set()
        for l in open(t / "eve.json") if (t / "eve.json").exists() else []:
            e = json.loads(l)
            if e["event_type"] == "alert":
                theirs.add(str(e["alert"]["signature_id"]))
        out = t / "u.json"
        subprocess.run([binary, "analyze", "-q", "--threads", "1", "-c", str(t / "c.toml"), "-r", str(rules), "-o", str(out), str(cap)],
                       capture_output=True, timeout=100, check=True)
        ours = {str(a["sid"]) for l in open(out) if (a := json.loads(l).get("alert")) and "sid" in a}
        n = len(usable) - len(bad)
        return d, (n, len(lines), why, theirs - bad, ours - bad, expected(d))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("tests", type=pathlib.Path)
    p.add_argument("--part", default="0/1")
    p.add_argument("--show", type=int, default=0)
    p.add_argument("--only", default="")
    p.add_argument("--reasons", action="store_true")
    a = p.parse_args()
    i, n = map(int, a.part.split("/"))
    dirs = sorted(d for d in a.tests.iterdir() if d.is_dir() and a.only in d.name and any(d.glob("*.rules")))[i::n]
    c, why, shown = collections.Counter(), collections.Counter(), 0
    with cf.ThreadPoolExecutor(os.cpu_count()) as ex:
        futures = {ex.submit(one, (a.binary, d)): d for d in dirs}
        for f in sorted(cf.as_completed(futures), key=lambda f: futures[f]):
            try:
                d, r = f.result()
            except Exception as e:
                c["failed"] += 1
                print("FAILED", futures[f].name, str(e)[-200:])
                continue
            if r == "crash":
                c["crashed"] += 1
                print(f"{d.name}: Suricata crashed")
                continue
            if r == "skip":
                c["newer"] += 1
                continue
            if r is None:
                continue
            tested, total, w, theirs, ours, want = r
            for sid in theirs ^ ours:
                if sid in want:
                    c["undertow right" if (sid in ours) == want[sid] else "suricata right"] += 1
            why.update(w)
            c["rules"] += total
            c["tested"] += tested
            c["captures"] += tested > 0
            c["both"] += len(theirs & ours)
            c["missed"] += len(theirs - ours)
            c["extra"] += len(ours - theirs)
            if theirs != ours and shown < a.show:
                shown += 1
                print(f"{d.name}: missed {sorted(theirs - ours)[:8]} extra {sorted(ours - theirs)[:8]}")
    if a.reasons:
        for r, k in why.most_common(40):
            print(f"{k:6} {r}")
    print(f"where they differ and the test suite says which is right: Undertow {c['undertow right']}, Suricata {c['suricata right']}")
    agree = c["tested"] - c["missed"] - c["extra"]
    print(f"Suricata {'.'.join(map(str, INSTALLED))}; {c['newer']} tests need another version or inline mode, and were skipped; Suricata crashed on {c['crashed']}")
    print(f"{c['captures']} captures, {c['rules']} rules, {c['tested']} usable by both programs; {c['failed']} runs failed\n"
          f"fired in both {c['both']}, only Suricata {c['missed']}, only Undertow {c['extra']}\n"
          f"same verdict for {agree} of {c['tested']} rule and capture pairs ({agree / max(c['tested'], 1):.2%})")


main()

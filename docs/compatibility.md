# Agreement with Suricata

`tools/compare_suricata.py` runs Undertow and Suricata 7.0.3 on the captures and rules of the
[suricata-verify](https://github.com/OISF/suricata-verify) test suite and compares which rules fire.
A rule and capture pair counts when both programs accept the rule. Undertow refuses keywords it
does not implement, and says why, so those pairs are left out rather than guessed at.

Tests are skipped when they require another Suricata version than 7.0.3, or need IPS mode,
`--set` overrides or exception policies, which have no counterpart in Undertow.

## Result

| | |
|---|---|
| Rule and capture pairs usable by both | 378 |
| Same verdict | 366 (96.8%) |
| Different, and the test suite says Undertow is right | 2 |
| Different, and the test suite says Suricata is right | 4 |

Run it with:

```
cargo build --release
python3 tools/compare_suricata.py target/release/undertow path/to/suricata-verify/tests
```

## Known differences

| Test | Why |
|---|---|
| `bug-5929-02`, `http2-keywords`, `transform-header-lowercase` | HTTP/2 is not parsed. Rules for it are matched against nothing. |
| `bug-6207-2` | SMTP is not parsed. |
| `bug-6402-01` | Inside a tunnel, Undertow inspects only the innermost packet. Suricata also matches packet rules against the outer layer of GENEVE. |
| `http-encoding-gzip-uncompressed`, `ssh-newkeys` | Undertow alerts as the test's own expectations say. Suricata 7.0.3 does not; later versions fixed it. |
| `bug-8862` | Suricata 7.0.3 crashes on the capture. |

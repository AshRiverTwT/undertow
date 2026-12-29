"""Writes a rule set shaped like a large community one: every rule has a string to look for,
spread over the payload and the HTTP, DNS and TLS buffers, with the odd pcre and byte test.
The strings are random, so the rules rarely fire and the cost measured is the cost of looking.

    python3 tools/bench_rules.py 20000 > bench.rules
"""

import random
import sys

n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
rnd = random.Random(7)
letters = "abcdefghijklmnopqrstuvwxyz0123456789"


def word(lo, hi):
    return "".join(rnd.choice(letters) for _ in range(rnd.randint(lo, hi)))


def hexbytes(k):
    return "|" + " ".join(f"{rnd.randrange(256):02x}" for _ in range(k)) + "|"


for i in range(n):
    kind = rnd.random()
    extra = ""
    if rnd.random() < 0.1:
        extra = f' pcre:"/{word(3, 6)}[0-9]{{2,}}/i";'
    if kind < 0.35:
        head = "alert http $HOME_NET any -> $EXTERNAL_NET any"
        body = f'http.uri; content:"/{word(4, 10)}.php"; nocase;'
        if rnd.random() < 0.3:
            body += f' http.user_agent; content:"{word(5, 12)}";'
    elif kind < 0.55:
        head = "alert dns $HOME_NET any -> any any"
        body = f'dns.query; content:"{word(6, 14)}.{rnd.choice(["com", "net", "ru", "top", "xyz"])}"; nocase; endswith;'
    elif kind < 0.70:
        head = "alert tls $HOME_NET any -> $EXTERNAL_NET any"
        body = f'tls.sni; content:"{word(6, 14)}"; nocase;'
    else:
        head = "alert tcp $EXTERNAL_NET any -> $HOME_NET any"
        body = f'flow:established,to_client; content:"{hexbytes(rnd.randint(4, 8))}"; depth:{rnd.randint(16, 400)};'
        if rnd.random() < 0.2:
            body += " byte_test:1,>,3,0;"
    print(f'{head} (msg:"bench {i}"; {body}{extra} sid:{3000000 + i}; rev:1;)')

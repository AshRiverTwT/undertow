use super::*;
use proptest::prelude::*;

struct Fields(Vec<(Buf, &'static [u8])>);
impl View for Fields {
    fn get(&self, b: Buf) -> Option<Cow<'_, [u8]>> {
        self.0.iter().find(|f| f.0 == b).map(|f| Cow::Borrowed(f.1))
    }
}

fn compile(rules: &[&str]) -> RuleSet {
    let (s, bad) = RuleSet::load(&[("t".into(), rules.join("\n"))], &HashMap::new());
    assert!(bad.is_empty(), "{bad:?}");
    s
}

fn with_ctx(app: &'static str, dir: Dir, bits: &mut Vec<u32>, f: impl FnOnce(&mut Ctx)) -> usize {
    let mut hits = Vec::new();
    let mut cx = Ctx {
        client: ([10, 0, 0, 1].into(), 40000),
        server: ([10, 0, 0, 2].into(), 80),
        proto: 6,
        dir,
        established: true,
        app,
        bits,
        hits: &mut hits,
    };
    f(&mut cx);
    hits.len()
}

/// Whether a rule with these options matches a payload.
fn hit(opts: &str, data: &[u8]) -> bool {
    let s = compile(&[&format!("alert tcp any any -> any any ({opts} sid:1;)")]);
    with_ctx("", Dir::ToServer, &mut Vec::new(), |cx| s.inspect_payload(cx, None, data, None)) == 1
}

#[test]
fn content_positions() {
    let d = b"GET /index.html HTTP/1.1";
    for (o, want) in [
        (r#"content:"index";"#, true),
        (r#"content:"INDEX";"#, false),
        (r#"content:"INDEX"; nocase;"#, true),
        (r#"content:"|47 45 54|";"#, true),
        (r#"content:"GET"; startswith;"#, true),
        (r#"content:"index"; startswith;"#, false),
        (r#"content:"1.1"; endswith;"#, true),
        (r#"content:"HTTP"; endswith;"#, false),
        (r#"content:"index"; offset:5; depth:5;"#, true),
        (r#"content:"index"; offset:5; depth:4;"#, false),
        (r#"content:"GET"; content:"index"; distance:2; within:5;"#, true),
        (r#"content:"GET"; content:"index"; distance:3;"#, false),
        (r#"content:"GET"; content:"index"; within:6;"#, false),
        (r#"content:"GET"; content:!"POST";"#, true),
        (r#"content:"GET"; content:!"html"; within:20;"#, false),
        (r#"content:"html"; isdataat:9,relative;"#, true),
        (r#"content:"html"; isdataat:10,relative;"#, false),
        (r#"content:"html"; isdataat:!10,relative;"#, true),
        (r#"content:"GET"; pcre:"/^ \/[a-z]+\.html/R";"#, true),
        (r#"content:"GET"; pcre:"/^index/R";"#, false),
        (r#"content:"GET"; bsize:24;"#, true),
        (r#"content:"GET"; bsize:>24;"#, false),
    ] {
        assert_eq!(hit(o, d), want, "{o}");
    }
}

/// The first "ab" is followed by the wrong thing, so the matcher has to go back for the second.
#[test]
fn matching_backtracks() {
    assert!(hit(r#"content:"ab"; content:"cd"; within:2;"#, b"ab..abcd"));
    assert!(hit(r#"content:"a"; pcre:"/b\d/R"; content:"z"; distance:0; within:1;"#, b"a b1 b2z"));
}

#[test]
fn numbers_from_the_traffic() {
    // A two-byte length, that many bytes, then a marker.
    let d = b"\x00\x03abcEND";
    assert!(hit(r#"content:"END"; byte_test:2,=,3,0;"#, d));
    assert!(!hit(r#"content:"END"; byte_test:2,>,3,0;"#, d));
    assert!(hit(r#"content:"END"; byte_test:1,&,2,1;"#, d));
    assert!(hit(r#"byte_jump:2,0; content:"END"; within:3;"#, d));
    assert!(hit(r#"byte_extract:2,0,n; content:"END"; distance:n; within:3;"#, d));
    assert!(hit(r#"content:"len="; byte_test:3,>,99,0,relative,string,dec;"#, b"len=120;"));
}

#[test]
fn stream_windows_keep_absolute_positions() {
    let s = compile(&[
        r#"alert tcp any any -> any any (content:"evil"; offset:0; depth:4; sid:1;)"#,
        r#"alert tcp any any -> any any (content:"split"; sid:2;)"#,
    ]);
    let run = |data: &[u8], w: (&[u8], u64)| {
        with_ctx("", Dir::ToServer, &mut Vec::new(), |cx| s.inspect_payload(cx, None, data, Some(w)))
    };
    // "evil" is at the window's start, but not at the stream's.
    assert_eq!(run(b"xx", (b"evilxx", 500)), 0);
    // A string across two segments.
    assert_eq!(run(b"lit", (b"..split", 0)), 1);
}

#[test]
fn flowbits_carry_state_between_messages() {
    let s = compile(&[
        r#"alert tcp any any -> any any (content:"two"; flowbits:isset,seen; sid:2;)"#,
        r#"alert tcp any any -> any any (content:"one"; flowbits:set,seen; flowbits:noalert; sid:3;)"#,
    ]);
    let mut bits = Vec::new();
    let mut run =
        |d: &[u8]| with_ctx("", Dir::ToServer, &mut bits, |cx| s.inspect_payload(cx, None, d, None));
    assert_eq!([run(b"two"), run(b"one"), run(b"two")], [0, 0, 1]);
    // Both in one packet: the setter goes first, whatever its number.
    assert_eq!(
        with_ctx("", Dir::ToServer, &mut Vec::new(), |cx| s.inspect_payload(cx, None, b"two one", None)),
        1
    );
}

#[test]
fn protocol_buffers_old_and_new_style() {
    let s = compile(&[
        r#"alert http any any -> any any (http.method; content:"POST"; http.uri; content:"/gate"; endswith; sid:1;)"#,
        r#"alert tcp any any -> any any (content:"POST"; http_method; content:"/gate"; http_uri; sid:2;)"#,
        r#"alert http any any -> any any (http.host; dotprefix; content:".evil.com"; endswith; sid:3;)"#,
        r#"alert http any any -> any any (http.uri; content:"/other"; sid:4;)"#,
        r#"alert http any any -> any any (pcre:"/gate$/U"; sid:5;)"#,
    ]);
    let v =
        Fields(vec![(Buf::HttpMethod, b"POST"), (Buf::HttpUri, b"/a/gate"), (Buf::HttpHost, b"evil.com")]);
    let run = |dir| with_ctx("http", dir, &mut Vec::new(), |cx| s.inspect_message(cx, &v));
    assert_eq!(run(Dir::ToServer), 4);
    assert_eq!(run(Dir::ToClient), 0);
}

#[test]
fn unsupported_rules_are_refused_with_a_reason() {
    for (r, why) in [
        ("alert tcp any any -> any any (content:\"a\"; lua:x.lua; sid:1;)", "lua: keyword is not supported"),
        ("alert tcp any any -> any any (pcre:\"/a(?=b)/\"; sid:1;)", "linear-time"),
        ("alert tcp any any -> any any (content:\"a\";)", "no sid"),
        ("alert tcp $NOPE any -> any any (sid:1;)", "unknown variable"),
        (
            "alert http any any -> any any (http.uri; content:\"a\"; http.stat_code; content:\"2\"; sid:1;)",
            "never travels",
        ),
    ] {
        let (s, bad) = RuleSet::load(&[("t".into(), r.into())], &HashMap::new());
        assert!(s.is_empty() && bad[0].reason.contains(why), "{bad:?}");
    }
}

#[test]
fn a_hostile_payload_cannot_make_matching_slow() {
    let s = compile(&[
        r#"alert tcp any any -> any any (content:"a"; content:"a"; distance:0; content:"a"; distance:0; content:"a"; distance:0; content:"b"; distance:0; sid:1;)"#,
    ]);
    let t = std::time::Instant::now();
    let d = vec![b'a'; 60_000];
    with_ctx("", Dir::ToServer, &mut Vec::new(), |cx| s.inspect_payload(cx, None, &d, None));
    assert!(t.elapsed().as_secs() < 2);
}

proptest! {
    /// The first pass is an optimisation, so it must never change the answer.
    #[test]
    fn prefilter_agrees_with_direct_evaluation(
        pats in proptest::collection::vec("[abAB]{1,3}", 1..8),
        data in "[abAB.]{0,30}",
        cut in 0usize..30,
    ) {
        let rules: Vec<String> = pats.iter().enumerate()
            .map(|(i, p)| format!("alert tcp any any -> any any (content:\"{p}\"; sid:{};)", i + 1)).collect();
        let s = compile(&rules.iter().map(String::as_str).collect::<Vec<_>>());
        let d = data.as_bytes();
        // Deliver the data as two segments of a stream, and collect what fires.
        let mut got = std::collections::BTreeSet::new();
        let cut = cut.min(d.len());
        for (seg, win) in [(&d[..cut], &d[..cut]), (&d[cut..], d)] {
            let mut hits = Vec::new();
            let mut cx = Ctx { client: ([1; 4].into(), 1), server: ([2; 4].into(), 2), proto: 6,
                dir: Dir::ToServer, established: true, app: "", bits: &mut Vec::new(), hits: &mut hits };
            s.inspect_payload(&mut cx, None, seg, Some((win, 0)));
            got.extend(hits.iter().map(|h| s.rules[*h as usize].sid));
        }
        let want = pats.iter().enumerate().filter(|(_, p)| data.contains(p.as_str())).map(|(i, _)| i as u32 + 1).collect();
        prop_assert_eq!(got, want);
    }

    #[test]
    fn parser_never_panics(s in "alert (tcp|http) (any|\\$X|\\[1.1.1.1,!2.2.2.2\\]) any -> any (any|[0-9:!\\[\\],]{1,6}) \\([ -~]{0,60}\\)") {
        let _ = parse::rule(&s, &HashMap::new());
    }
}

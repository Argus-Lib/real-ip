use argus_realip::{create_resolver, parse_cdn_ranges, ResolverOptions};
use serde_json::Value;
use std::fs;

#[test]
fn range_parser_vectors() {
    let raw = fs::read_to_string("../spec/vectors/cdn-ranges-v1.json").unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let mut fails = 0;
    for c in doc["cases"].as_array().unwrap() {
        let name = c["cdn"].as_str().unwrap();
        let text = c["text"].as_str().unwrap();
        let want: Vec<String> = c["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        match parse_cdn_ranges(name, text) {
            Ok(got) if got == want => {}
            Ok(got) => {
                eprintln!("FAIL {}: got {:?} want {:?}", c["name"], got, want);
                fails += 1;
            }
            Err(e) => {
                eprintln!("FAIL {}: error {}", c["name"], e);
                fails += 1;
            }
        }
    }
    assert_eq!(fails, 0, "range parser conformance failures");
}

#[test]
fn resolver_auto_detects() {
    let cf = "203.0.113.0/24\n2001:db8:cf::/48\n".to_string();
    let r = create_resolver(
        ResolverOptions {
            auto: true,
            ..Default::default()
        },
        move |url: &str| {
            if url.contains("cloudflare") {
                Ok(cf.clone())
            } else {
                Err("skip".into())
            }
        },
    )
    .unwrap();
    let h = vec![("cf-connecting-ip".to_string(), "192.0.2.7".to_string())];
    assert_eq!(r.resolve("203.0.113.10", &h).as_deref(), Some("192.0.2.7"));
    let h2 = vec![("cf-connecting-ip".to_string(), "10.0.0.1".to_string())];
    assert_eq!(r.resolve("192.0.2.55", &h2).as_deref(), Some("192.0.2.55"));
}

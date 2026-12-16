use argus_realip::{real_ip, Options};
use serde_json::Value;
use std::fs;

#[test]
fn vectors() {
    let raw = fs::read_to_string("../spec/vectors/realip-v1.json").unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let mut fails = 0;
    for c in doc["cases"].as_array().unwrap() {
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(obj) = c["headers"].as_object() {
            for (k, v) in obj {
                match v {
                    Value::String(s) => headers.push((k.clone(), s.clone())),
                    Value::Array(a) => {
                        for s in a {
                            headers.push((k.clone(), s.as_str().unwrap().to_string()));
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut o = Options::default();
        if let Some(cfg) = c.get("config") {
            if !cfg["trusted_proxies"].is_null() {
                o.trusted_proxies = cfg["trusted_proxies"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect();
            }
            if !cfg["header_order"].is_null() {
                o.header_order = cfg["header_order"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect();
            }
            if let Some(d) = cfg.get("demap_ipv4") {
                if !d.is_null() {
                    o.demap_ipv4 = Some(d.as_bool().unwrap());
                }
            }
        }
        let got = real_ip(c["remoteAddr"].as_str().unwrap(), &headers, &o);
        let want = match &c["expect"] {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            _ => None,
        };
        if got != want {
            fails += 1;
            eprintln!("FAIL {}: got {:?} want {:?}", c["name"], got, want);
        }
    }
    assert_eq!(fails, 0, "rust conformance failures");
}

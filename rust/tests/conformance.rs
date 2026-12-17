use argus_realip::{detect_cdn, real_ip, Cdn, Options};
use serde_json::Value;
use std::fs;

fn load(path: &str) -> Vec<Value> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<Value>(&raw).unwrap()["cases"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

fn str_vec(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn vectors() {
    let mut cases = load("../spec/vectors/realip-v1.json");
    cases.extend(load("../spec/vectors/cdn-v1.json"));
    let mut fails = 0;
    for c in &cases {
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
                o.trusted_proxies = str_vec(&cfg["trusted_proxies"]);
            }
            if !cfg["header_order"].is_null() {
                o.header_order = str_vec(&cfg["header_order"]);
            }
            if let Some(d) = cfg.get("demap_ipv4") {
                if !d.is_null() {
                    o.demap_ipv4 = Some(d.as_bool().unwrap());
                }
            }
            if let Some(cdn) = cfg.get("cdn").and_then(|v| v.as_array()) {
                for e in cdn {
                    o.cdn.push(Cdn {
                        name: e["name"].as_str().unwrap_or("").to_string(),
                        header: e["header"].as_str().unwrap_or("").to_string(),
                        ranges: str_vec(&e["ranges"]),
                    });
                }
            }
        }
        let remote = c["remoteAddr"].as_str().unwrap();
        let got = if c["detect"].as_bool().unwrap_or(false) {
            detect_cdn(remote, &headers, &o.cdn, o.demap_ipv4.unwrap_or(true))
                .map(|d| d.name)
        } else {
            real_ip(remote, &headers, &o)
        };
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

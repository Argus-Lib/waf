use argus_waf::Waf;
use serde_json::Value;

#[test]
fn vectors() {
    let raw = std::fs::read_to_string("../spec/vectors/waf-v1.json").unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    let waf = Waf::new("enforce", v["blockThreshold"].as_i64().unwrap());
    for c in v["cases"].as_array().unwrap() {
        let r = waf.inspect(c["payload"].as_str().unwrap());
        assert_eq!(r.blocked, c["expectBlocked"].as_bool().unwrap(), "blocked {}", c["name"]);
        for want in c["expectHit"].as_array().unwrap() {
            let w = want.as_str().unwrap();
            assert!(r.hits.contains(&w), "{} missing {}", c["name"], w);
        }
    }
}

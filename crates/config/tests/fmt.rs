// SPDX-License-Identifier: GPL-2.0-only

use std::fs;

use octorsvpn_config::{
    config_examples_dir, format_json, init_document_with_site_id, load_str, parse_site_id_arg,
    random_site_id_with,
};

#[test]
fn init_document_is_pretty_minimal_site_id() {
    let text = init_document_with_site_id(42).expect("site id 42");
    assert_eq!(text, "{\n  \"site_id\": 42\n}\n");
    let config = load_str(&text).expect("init document loads");
    assert_eq!(config.site_id, 42);
}

#[test]
fn parse_site_id_rejects_zero_and_garbage() {
    assert!(parse_site_id_arg("0").is_err());
    assert!(parse_site_id_arg("nope").is_err());
    assert!(parse_site_id_arg("4294967296").is_err());
    assert_eq!(parse_site_id_arg("7").expect("7"), 7);
}

#[test]
fn random_site_id_skips_zero_and_differs_across_seeds() {
    let mut first = [0u32, 11].into_iter();
    let a = random_site_id_with(&mut || Ok(first.next().expect("draw"))).expect("a");
    assert_eq!(a, 11);
    let mut left = [21u32].into_iter();
    let mut right = [22u32].into_iter();
    let b = random_site_id_with(&mut || Ok(left.next().expect("draw"))).expect("b");
    let c = random_site_id_with(&mut || Ok(right.next().expect("draw"))).expect("c");
    assert_ne!(b, 0);
    assert_ne!(c, 0);
    assert_ne!(b, c);
}

#[test]
fn fmt_is_idempotent_on_pin_examples() {
    let dir = config_examples_dir();
    for entry in fs::read_dir(&dir).expect("read examples") {
        let path = entry.expect("example entry").path();
        let name = path.file_name().unwrap().to_string_lossy();
        if !name.ends_with(".json") {
            continue;
        }
        let original = fs::read_to_string(&path).expect("read example");
        let once = format_json(&original).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert!(once.ends_with('\n'), "{name} missing trailing newline");
        assert!(
            once.contains("\n  ") || !once.contains('\n'),
            "{name} is not 2-space indented:\n{once}"
        );
        let twice = format_json(&once).expect("second fmt");
        assert_eq!(once, twice, "{name} fmt is not idempotent");
    }
}

#[test]
fn fmt_uses_two_space_indent() {
    let formatted =
        format_json(r#"{"site_id":100,"endpoints":[{"name":"loop0","type":"loop"}]}"#).unwrap();
    assert_eq!(
        formatted,
        "{\n  \"site_id\": 100,\n  \"endpoints\": [\n    {\n      \"name\": \"loop0\",\n      \"type\": \"loop\"\n    }\n  ]\n}\n"
    );
}

// SPDX-License-Identifier: GPL-2.0-only

//! Text, JSON, and journal encodings of catalog records.

use octorsvpn_log::{Catalog, Fields, Format, Level, LoggerBuilder};

fn catalog() -> Catalog {
    Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"))
}

fn logger(format: Format) -> octorsvpn_log::Logger {
    LoggerBuilder::new(catalog(), "v0.7.0-dev")
        .format(format)
        .level(Level::Debug)
        .buffer_sink()
        .build()
        .unwrap_or_else(|err| panic!("{err}"))
}

#[test]
fn format_parse_as_str_and_unknown() {
    assert_eq!(Format::Auto.as_str(), "auto");
    assert_eq!(Format::Text.as_str(), "text");
    assert_eq!(Format::Json.as_str(), "json");
    assert_eq!(Format::Journal.as_str(), "journal");
    assert_eq!(Format::parse("auto").unwrap(), Format::Auto);
    assert_eq!(Format::parse("text").unwrap(), Format::Text);
    assert_eq!(Format::parse("json").unwrap(), Format::Json);
    assert_eq!(Format::parse("journal").unwrap(), Format::Journal);
    let err = Format::parse("xml").unwrap_err();
    assert!(err.contains("unknown log format"), "{err}");
    assert_eq!(Format::Text.resolve(), Format::Text);
    assert_eq!(Format::Json.resolve(), Format::Json);
    assert_eq!(Format::Journal.resolve(), Format::Journal);
    let resolved = Format::Auto.resolve();
    assert!(
        resolved == Format::Text || resolved == Format::Json,
        "{resolved:?}"
    );
}

#[test]
fn auto_resolves_from_injected_terminal_flag() {
    assert_eq!(Format::Auto.resolve_for(true), Format::Text);
    assert_eq!(Format::Auto.resolve_for(false), Format::Json);
    assert_eq!(Format::Text.resolve_for(true), Format::Text);
    assert_eq!(Format::Text.resolve_for(false), Format::Text);
    assert_eq!(Format::Json.resolve_for(true), Format::Json);
    assert_eq!(Format::Json.resolve_for(false), Format::Json);
    assert_eq!(Format::Journal.resolve_for(true), Format::Journal);
    assert_eq!(Format::Journal.resolve_for(false), Format::Journal);
    use std::io::IsTerminal;
    assert_eq!(
        Format::Auto.resolve(),
        Format::Auto.resolve_for(std::io::stderr().is_terminal())
    );
}

#[test]
fn text_format_writes_required_fields_and_quotes_spaces() {
    let logger = logger(Format::Text);
    logger
        .emit_catalog(
            Level::Notice,
            "OVPN-N1001",
            Fields::new()
                .reason("ready now")
                .site("lab")
                .path("wan")
                .peer("peer-a")
                .endpoint("loop0")
                .family(octorsvpn_log::Family::Ipv4)
                .extra("note", "two words"),
        )
        .unwrap();
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    assert!(text.starts_with("NOTICE OVPN-N1001 daemon ready"), "{text}");
    assert!(text.contains("reason=\"ready now\""), "{text}");
    assert!(text.contains("site=lab"), "{text}");
    assert!(text.contains("path=wan"), "{text}");
    assert!(text.contains("peer=peer-a"), "{text}");
    assert!(text.contains("endpoint=loop0"), "{text}");
    assert!(text.contains("family=ipv4"), "{text}");
    assert!(text.contains("note=\"two words\""), "{text}");
    assert!(text.contains("version=v0.7.0-dev"), "{text}");
}

#[test]
fn text_format_writes_an_error_stack() {
    let logger = logger(Format::Text);
    logger
        .emit_catalog(Level::Err, "OVPN-E1001", Fields::new().reason("boom"))
        .unwrap();
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    assert!(text.starts_with("ERR OVPN-E1001"), "{text}");
    assert!(text.contains("reason=boom"), "{text}");
    assert!(text.lines().count() > 1, "{text}");
}

#[test]
fn journal_format_prefixes_syslog_priority() {
    let logger = logger(Format::Journal);
    logger
        .emit_catalog(Level::Err, "OVPN-E1001", Fields::new().reason("boom"))
        .unwrap();
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    assert!(text.starts_with("<3>ERR OVPN-E1001"), "{text}");
    assert!(text.contains("reason=boom"), "{text}");
}

#[test]
fn json_format_is_one_object_per_line() {
    let logger = logger(Format::Json);
    logger
        .emit_catalog(Level::Info, "OVPN-N1001", Fields::new())
        .unwrap();
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    let line = text.lines().next().expect("line");
    let value: serde_json::Value = serde_json::from_str(line).expect("json");
    assert_eq!(value["code"], "OVPN-N1001");
    assert_eq!(value["level"], "INFO");
}

#[test]
fn hangup_can_switch_format_and_subsystem_level() {
    let logger = logger(Format::Json);
    logger.set_format(Format::Text);
    logger.set_subsystem_level("core", Level::Err);
    logger
        .emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())
        .unwrap();
    assert!(logger.captured().is_empty());

    logger.set_subsystem_level("core", Level::Notice);
    logger
        .emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())
        .unwrap();
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    assert!(text.starts_with("NOTICE OVPN-N1001"), "{text}");
}

#[test]
fn empty_version_and_unknown_code_are_rejected() {
    let err = match LoggerBuilder::new(catalog(), "").buffer_sink().build() {
        Ok(_) => panic!("empty version must fail"),
        Err(err) => err,
    };
    assert!(err.contains("version is empty"), "{err}");

    let logger = logger(Format::Json);
    let mismatch = logger
        .emit(
            Level::Info,
            "wire",
            "OVPN-N1001",
            "daemon ready",
            Fields::new(),
        )
        .unwrap_err();
    assert!(mismatch.contains("belongs to subsystem"), "{mismatch}");
}

#[test]
fn shrinking_ring_drops_oldest_records() {
    let logger = LoggerBuilder::new(catalog(), "v0.7.0-dev")
        .format(Format::Json)
        .ring_size(4)
        .buffer_sink()
        .build()
        .unwrap();
    for _ in 0..4 {
        logger
            .emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())
            .unwrap();
    }
    logger.set_ring_size(2);
    assert_eq!(logger.ring().len(), 2);
}

#[test]
fn recover_panic_ok_and_non_string_payload() {
    let logger = logger(Format::Json);
    let ok =
        octorsvpn_log::recover_panic(&logger, "core", Ok::<i32, Box<dyn std::any::Any + Send>>(7))
            .unwrap();
    assert_eq!(ok, 7);

    let payload = std::panic::catch_unwind(|| {
        std::panic::panic_any(42u8);
    });
    let err = octorsvpn_log::recover_panic(&logger, "core", payload).unwrap_err();
    assert!(err.contains("panic payload is not a string"), "{err}");
}

#[test]
fn level_display_priority_and_stack_rule() {
    assert_eq!(Level::Notice.to_string(), "NOTICE");
    assert_eq!(Level::Emerg.syslog_priority(), 0);
    assert_eq!(Level::Alert.syslog_priority(), 1);
    assert_eq!(Level::Crit.syslog_priority(), 2);
    assert_eq!(Level::Err.syslog_priority(), 3);
    assert_eq!(Level::Warning.syslog_priority(), 4);
    assert_eq!(Level::Notice.syslog_priority(), 5);
    assert_eq!(Level::Info.syslog_priority(), 6);
    assert_eq!(Level::Debug.syslog_priority(), 7);
    assert!(Level::Err.requires_stack());
    assert!(Level::Crit.requires_stack());
    assert!(!Level::Warning.requires_stack());
    assert_eq!(Level::DEFAULT, Level::Info);
}

#[test]
fn family_as_str() {
    assert_eq!(octorsvpn_log::Family::Ipv4.as_str(), "ipv4");
    assert_eq!(octorsvpn_log::Family::Ipv6.as_str(), "ipv6");
}

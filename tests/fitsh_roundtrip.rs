#![cfg(feature = "vm-view")]
//! Check source recovery against the independent compiler on native builds.
use fitsh_compiler::lang::{lang_to_ircode, lang_to_ircode_with_sourcemap};
use hacash_sdk::code;
use vmwire::rt::Bytecode::{ALLOC, GET, GET0, GET1, GET2, GET3, RET};

#[test]
fn explicit_small_slot_operands_do_not_collapse_to_short_opcodes() {
    for (slot, compact) in [GET0, GET1, GET2, GET3].into_iter().enumerate() {
        let bytes = [ALLOC as u8, 5, RET as u8, GET as u8, slot as u8];
        let short = [ALLOC as u8, 5, RET as u8, compact as u8];
        for mode in ["fitsh", "fitsh_review"] {
            let print = |ir: &[u8]| {
                code(
                    &hex::encode(ir),
                    "1",
                    Some(mode),
                    None,
                    None,
                    None,
                    hacash_sdk::CodecProfile::mainnet().address_policy(),
                )
                .unwrap()
                .text
            };
            let text = print(&bytes);
            assert!(text.contains(&format!("local({slot})")), "{text}");
            assert_eq!(
                lang_to_ircode(&text, hacash_sdk::CodecProfile::mainnet().address_policy())
                    .unwrap(),
                bytes,
                "{text}"
            );
            let text = print(&short);
            assert!(text.contains(&format!("${slot}")), "{text}");
            assert_eq!(
                lang_to_ircode(&text, hacash_sdk::CodecProfile::mainnet().address_policy())
                    .unwrap(),
                short,
                "{text}"
            );
        }
    }
}

#[test]
fn explicit_frame_size_survives_parameter_and_slot_recovery() {
    use fitsh_compiler::ir::{FitExt, FitIR, VmIR, parse_ir_block};
    use fitsh_view::lang::format_ir_body;

    for (program, expected, keep_alloc) in [
        ("param { a, b }\nreturn b", "param { a, b }", true),
        ("var out = 1\nreturn out", "out $0 = 1", true),
        ("var out $3 = 1\nreturn out", "out $3 = 1", false),
        ("var out = 1\nreturn out", "out = 1", false),
    ] {
        let (mut bytes, map) = lang_to_ircode_with_sourcemap(
            program,
            hacash_sdk::CodecProfile::mainnet().address_policy(),
        )
        .unwrap();
        assert_eq!(bytes[0], ALLOC as u8);
        if keep_alloc {
            bytes[1] = 5;
        }
        let vm = parse_ir_block(&bytes, &mut 0).unwrap();
        let printed = format_ir_body(
            &vm,
            Some(&map),
            "  ",
            hacash_sdk::CodecProfile::mainnet().address_policy(),
        );
        let FitIR::Array(lifted) = VmIR::Array(vm).lift::<FitExt>() else {
            panic!("lifting a body should preserve the root block");
        };
        assert_eq!(
            format_ir_body(
                &lifted,
                Some(&map),
                "  ",
                hacash_sdk::CodecProfile::mainnet().address_policy()
            ),
            printed
        );
        let map = map.to_json().unwrap();
        let out = code(
            &hex::encode(&bytes),
            "1",
            Some("fitsh"),
            Some(&map),
            None,
            None,
            hacash_sdk::CodecProfile::mainnet().address_policy(),
        )
        .unwrap();
        assert!(out.text.contains(expected), "{}", out.text);
        assert_eq!(
            out.text.contains("local_alloc("),
            keep_alloc,
            "{}",
            out.text
        );
        assert_eq!(
            lang_to_ircode(
                &out.text,
                hacash_sdk::CodecProfile::mainnet().address_policy()
            )
            .unwrap(),
            bytes,
            "{}",
            out.text
        );
    }
}

#[test]
fn structured_exit_roundtrips_with_and_without_a_value() {
    for hex in ["f20001f900ef", "eef30002f20001f9012526"] {
        for mode in ["fitsh", "fitsh_review"] {
            let out = code(
                hex,
                "1",
                Some(mode),
                None,
                None,
                None,
                hacash_sdk::CodecProfile::mainnet().address_policy(),
            )
            .unwrap();
            assert!(out.text.contains("ir_leave("), "{}", out.text);
            assert_eq!(
                lang_to_ircode(
                    &out.text,
                    hacash_sdk::CodecProfile::mainnet().address_policy()
                )
                .unwrap(),
                hex::decode(hex).unwrap(),
                "{mode} lost a target or value in {}",
                out.text
            );
        }
    }
}

/// Real maincall-shaped block (ext call + assert), built through the fitsh
/// parser so the named-display path is exercised end to end.
fn maincall_ircode_hex() -> String {
    let program = "var out = callext Pool::0x25226e33(0u64, 1000000u64, 0x00e63c33a796b3032ce6b856f68fccf06608d9ed18, 0x)\nassert out >= 1000u64\nend\n";
    let codes = lang_to_ircode(
        &format!("lib Pool = 1\n{program}"),
        hacash_sdk::CodecProfile::mainnet().address_policy(),
    )
    .unwrap();
    hex::encode(codes)
}

#[test]
fn fitsh_named_mode_applies_validated_lib_aliases() {
    let codes = maincall_ircode_hex();
    let selector = hex::encode(vmwire::rt::calc_func_sign("swap"));
    let map = format!(
        r#"{{"libs":[{{"idx":1,"name":"AMM","address":"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"}}],"funcs":[{{"sig":"{selector}","name":"swap"}}],"slots":["out"],"lets":[],"vars":[],"params":[],"param_prelude_count":null,"consts":[]}}"#
    );
    let out = code(
        &codes,
        "1",
        Some("fitsh"),
        Some(&map),
        None,
        None,
        hacash_sdk::CodecProfile::mainnet().address_policy(),
    )
    .unwrap();
    assert_eq!(out.format, "fitsh");
    assert!(
        out.text.contains("AMM."),
        "lib alias must replace ext(1): {}",
        out.text
    );
    assert!(
        !out.text.contains("ext(1)"),
        "raw ext index must be gone: {}",
        out.text
    );
    assert!(
        !out.text.contains("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"),
        "untrusted map address must be dropped from text: {}",
        out.text
    );
    assert!(
        out.text.contains("swap"),
        "validated selector name must appear: {}",
        out.text
    );
    assert!(
        out.text.contains("out"),
        "validated slot name must appear: {}",
        out.text
    );
    // Source-level sugar: name-only declaration + bare alias call.
    assert!(
        out.text.contains("var out = AMM.swap("),
        "named short call form: {}",
        out.text
    );
    assert!(
        !out.text.contains("$0"),
        "slot id must not shadow the name: {}",
        out.text
    );
    assert!(
        !out.text.contains("call edit"),
        "edit-effect ext calls use the bare alias form: {}",
        out.text
    );
    // Compilability: the named text must reparse to the very same IR through
    // the real fitsh frontend — with NO external lib bindings, because the
    // emitted `lib AMM = 1` prelude carries the binding itself.
    assert_eq!(
        lang_to_ircode(
            &out.text,
            hacash_sdk::CodecProfile::mainnet().address_policy()
        )
        .unwrap(),
        hex::decode(&codes).unwrap(),
        "named text must recompile to the same IR: {}",
        out.text
    );
    assert_eq!(out.sourcemap_status, "accepted");
    assert!(out.sourcemap_labels.iter().any(|v| v == "lib AMM = 1"));
    assert!(out.sourcemap_labels.iter().any(|v| v.contains(&selector)));
}

#[test]
fn fitsh_named_mode_drops_hostile_labels() {
    let codes = maincall_ircode_hex();
    let selector = hex::encode(vmwire::rt::calc_func_sign("swap"));
    // Wrong-signature function label, code-injecting slot label, non-identifier
    // lib alias: none may reach the displayed text.
    let map = format!(
        r#"{{"libs":[{{"idx":1,"name":"bad alias!","address":null}}],"funcs":[{{"sig":"{selector}","name":"swap"}},{{"sig":"deadbeef","name":"lie"}}],"slots":["out\nassert false //"],"lets":[],"vars":[],"params":[],"param_prelude_count":null,"consts":[]}}"#
    );
    let out = code(
        &codes,
        "1",
        Some("fitsh"),
        Some(&map),
        None,
        None,
        hacash_sdk::CodecProfile::mainnet().address_policy(),
    )
    .unwrap();
    assert_eq!(out.sourcemap_status, "partial");
    assert!(!out.warnings.is_empty());
    assert!(
        !out.text.contains("bad alias"),
        "invalid lib alias must fall back to ext(): {}",
        out.text
    );
    assert!(
        out.text.contains("ext(1)"),
        "fallback keeps the numeric index: {}",
        out.text
    );
    assert!(
        !out.text.contains("lie"),
        "wrong-signature label must not appear: {}",
        out.text
    );
    assert!(
        !out.text.contains("assert false"),
        "slot label must not inject code: {}",
        out.text
    );
    // The one honest entry still applies.
    assert!(
        out.text.contains("swap"),
        "valid labels keep working alongside dropped ones: {}",
        out.text
    );
}

/// Multi-param maincall (`param { a, b }` compiles to the ALLOC+UNPACK
/// prelude), built through the fitsh parser; returns (codes hex, the
/// program's own sourcemap JSON).
fn maincall_param_ircode() -> (String, String) {
    let program = "param { a, b }\nrequire a > b, 1\nend\n";
    let (codes, smap) = lang_to_ircode_with_sourcemap(
        program,
        hacash_sdk::CodecProfile::mainnet().address_policy(),
    )
    .unwrap();
    (
        hex::encode(codes),
        fitsh_view::lang::SourceMap::to_json(&smap).unwrap(),
    )
}

#[test]
fn fitsh_named_mode_binds_multi_param_maincall() {
    let (codes, map) = maincall_param_ircode();
    let out = code(
        &codes,
        "1",
        Some("fitsh"),
        Some(&map),
        None,
        None,
        hacash_sdk::CodecProfile::mainnet().address_policy(),
    )
    .unwrap();
    assert_eq!(out.sourcemap_status, "accepted", "{:?}", out.warnings);
    assert!(
        out.text.contains("param { a, b }"),
        "sanitized map must carry params so the binding line prints: {}",
        out.text
    );
    assert!(out.text.contains("require a > b"), "{}", out.text);
    assert_eq!(
        lang_to_ircode(
            &out.text,
            hacash_sdk::CodecProfile::mainnet().address_policy()
        )
        .unwrap(),
        hex::decode(&codes).unwrap(),
        "named text must recompile to the same IR: {}",
        out.text
    );
}

#[test]
fn fitsh_named_mode_degrades_unbound_param_names_to_slots() {
    let (codes, _) = maincall_param_ircode();
    // Valid slot names but no params: nothing declares `a`/`b`, so the body
    // must degrade to `$0`/`$1` with the ALLOC+UNPACK prelude kept intact —
    // not reference names that no printed line ever binds.
    let map = r#"{"slots":["a","b"]}"#;
    let out = code(
        &codes,
        "1",
        Some("fitsh"),
        Some(map),
        None,
        None,
        hacash_sdk::CodecProfile::mainnet().address_policy(),
    )
    .unwrap();
    assert!(out.text.contains("local_alloc(2)"), "{}", out.text);
    assert!(out.text.contains("unpack(roll_0(), 0)"), "{}", out.text);
    assert!(out.text.contains("require $0 > $1"), "{}", out.text);
    assert!(!out.text.contains("require a > b"), "{}", out.text);
    assert_eq!(
        lang_to_ircode(
            &out.text,
            hacash_sdk::CodecProfile::mainnet().address_policy()
        )
        .unwrap(),
        hex::decode(&codes).unwrap(),
        "degraded text must recompile to the same IR: {}",
        out.text
    );
}

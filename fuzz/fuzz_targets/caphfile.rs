//! Caphfiles and Caddyfiles (caph-config): an operator's typo must give an
//! error, never a panic, and a translated Caddyfile must load or fail
//! cleanly.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // `import` would read files: keep the fuzzer inside its input.
    if text.contains("import") {
        return;
    }
    let _ = caph_config::load_str("Caphfile", text, &|_| None);
    if let Ok(translation) = caph_config::caddy::translate("Caddyfile", text) {
        let _ = caph_config::load_str("Caphfile", &translation.caphfile, &|_| None);
    }
});

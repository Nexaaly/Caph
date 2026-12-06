//! External-tool expectations shared by the CLI integration tests.

pub fn skip(reason: &str) {
    assert!(
        std::env::var_os("CAPH_REQUIRE_TOOLS").is_none(),
        "required test tool missing: {reason}"
    );
    eprintln!("skipped: {reason}");
}

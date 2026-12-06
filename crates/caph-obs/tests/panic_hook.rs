//! The panic hook is process-wide, so it gets a test binary of its own.

#[test]
fn panics_are_counted_and_registered_with_their_location() {
    caph_obs::trace::install_panic_hook();
    let result = std::thread::Builder::new()
        .name("doomed".into())
        .spawn(|| panic!("deliberate test panic"))
        .unwrap()
        .join();
    assert!(result.is_err());
    assert_eq!(caph_obs::trace::panics(), 1);
    let rows = caph_obs::trace::anomalies();
    let row = rows
        .iter()
        .find(|r| r.signature.starts_with("panic at "))
        .expect("registered");
    assert!(row.ours);
    assert!(row.signature.contains("panic_hook.rs"), "{}", row.signature);
}

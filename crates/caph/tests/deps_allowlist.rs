//! Enforces the dependency policy: our own code on Rust std, plus exactly three
//! audited third-party runtime crates, each pinned to one exact version.

use std::{path::Path, process::Command};

use caph_codec::json::{self, Value};

const RUNTIME_ALLOWED: &[&str] = &["tokio", "rustls", "aws-lc-rs"];
/// Test-only crates that never ship in the binary.
const DEV_ALLOWED: &[&str] = &[];

#[test]
fn workspace_uses_only_allowed_third_party_crates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
            "--manifest-path",
        ])
        .arg(root.join("Cargo.toml"))
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata =
        json::parse(&String::from_utf8(output.stdout).unwrap()).expect("parse cargo metadata");

    let mut violations = Vec::new();
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .expect("packages");
    assert!(
        packages.len() >= 10,
        "expected every workspace crate in the metadata"
    );
    for package in packages {
        let package_name = package.get("name").and_then(Value::as_str).unwrap();
        for dependency in package
            .get("dependencies")
            .and_then(Value::as_array)
            .unwrap()
        {
            let name = dependency.get("name").and_then(Value::as_str).unwrap();
            if dependency.get("path").is_some() {
                continue; // our own workspace crate
            }
            let kind = dependency
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("normal");
            let requirement = dependency.get("req").and_then(Value::as_str).unwrap_or("");
            let allowed = match kind {
                "normal" => RUNTIME_ALLOWED.contains(&name),
                "dev" => DEV_ALLOWED.contains(&name),
                _ => false,
            };
            if !allowed {
                violations.push(format!(
                    "{package_name}: {kind} dependency `{name}` is not allowed"
                ));
            } else if kind == "normal" && !requirement.starts_with('=') {
                violations.push(format!(
                    "{package_name}: `{name}` must be pinned with `=`, found `{requirement}`"
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "dependency policy violations:\n{}",
        violations.join("\n")
    );
}

//! The `caph` binary entrypoint.

use std::process::ExitCode;

fn main() -> ExitCode {
    caph::main_with_modules(caph_proxy::ModuleRegistry::new())
}

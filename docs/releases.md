# Versions and releases

Caph follows [Semantic Versioning 2.0.0](https://semver.org/).
The version in `[workspace.package]` in the root `Cargo.toml` is the source
of truth. Workspace packages inherit it. The CLI, startup log and admin
status response obtain their version from `CARGO_PKG_VERSION`.

`caph version` reads the installed binary. `caph status --config
/etc/caph/Caphfile` reads the running process, which can differ from an
installed replacement before an upgrade. Record both when checking a deployment.

## Public interface

Release compatibility covers the documented Caphfile directives, aliases,
defaults and behavior in `docs/caphfile.md`; documented CLI commands, flags
and exit behavior in [docs/admin.md](admin.md); the admin endpoints and
status fields documented there; and
documented routing, forwarding, cache, TLS and certificate behavior.
Changes to these interfaces must be described in release notes.
Private, unpublished workspace crates are implementation details.

1.0.0 is the first production release. The documented
interface above is the compatibility baseline for 1.x releases. A version in
source alone does not mean a binary has been released or deployed.

## Choosing the next version

During initial development (`0.y.z`), the interface is not yet stable.
Our policy still uses meaningful increments: a compatible fix increments
the patch, while a feature or incompatible change increments the minor
and resets the patch to zero. Describe incompatible changes and migration
steps even during this phase.

From 1.0.0:

- Compatible fixes increment PATCH.
- Compatible additions or deprecations increment MINOR and reset PATCH.
- Incompatible interface changes increment MAJOR and reset MINOR and PATCH.

Use a suffix such as `-rc.1` for a prerelease. Optional `+git.<revision>`
build metadata identifies provenance and does not affect SemVer ordering.
It does not replace a release increment when the released code changes.

Once a version is released, its contents are immutable. Changed code needs
a new release version. Git tags may use the conventional `v` prefix,
for example `v0.2.0`; the package version itself is `0.2.0`.

## Evidence for each release

Retain the version, exact source revision and dirty-state information,
binary SHA-256, target architecture, compiler version, validation results
and release notes. Test results must identify the binary actually tested;
a shared version string alone cannot distinguish development builds.
Run `tools/gate.sh` before every deployment. A version-policy change does
not itself authorize a commit, tag, release or deployment.

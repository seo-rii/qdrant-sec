//! The conformance suite (test signers, database fixtures) is a test-only feature: no
//! production crate of the workspace may enable it on a normal dependency edge.

use std::process::Command;

#[test]
fn conformance_feature_is_not_in_production_builds() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    for package in ["sec-service", "sec-client", "sec-migrate"] {
        let out = Command::new(&cargo)
            .args([
                "tree",
                "--offline",
                "--manifest-path",
                manifest,
                "-p",
                package,
                "-e",
                "features,normal",
                "-i",
                "sec-state",
                "--prefix",
                "none",
            ])
            .output()
            .expect("run cargo tree");
        assert!(
            out.status.success(),
            "cargo tree failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let tree = String::from_utf8_lossy(&out.stdout);
        if package == "sec-service" {
            assert!(tree.contains("sec-state"), "no sec-state edge?\n{tree}");
        }
        assert!(
            !tree.contains("feature \"conformance\""),
            "{package} enables sec-state/conformance in a production build:\n{tree}"
        );
    }
}

//! SARIF output snapshot. Regenerate with
//! `NGXLINT_UPDATE_SNAPSHOTS=1 cargo test --test snapshot` after an
//! intentional change and review the diff.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use ngxlint::loader::{load_file, LoadOptions};
use ngxlint::report::render_sarif;

const SNAPSHOT: &str = "tests/snapshots/sarif.json";

#[test]
fn sarif_snapshot() {
    let cfg = load_file(
        Path::new("tests/fixtures/snapshot/nginx.conf"),
        &LoadOptions::default(),
    )
    .unwrap();
    let items = ngxlint::check(&cfg, &HashSet::new());
    let actual = render_sarif(&items).replace(
        &format!("\"version\": \"{}\"", env!("CARGO_PKG_VERSION")),
        "\"version\": \"<version>\"",
    );
    if std::env::var_os("NGXLINT_UPDATE_SNAPSHOTS").is_some() {
        fs::write(SNAPSHOT, &actual).unwrap();
        return;
    }
    let expected = fs::read_to_string(SNAPSHOT)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        expected == actual,
        "SARIF output differs from {SNAPSHOT}; rerun with NGXLINT_UPDATE_SNAPSHOTS=1 \
         if the change is intended.\n--- actual ---\n{actual}--- end ---"
    );
}

//! Include resolution against fixture trees.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use ngxlint::loader::{load_file, LoadOptions};
use ngxlint::parser::Directive;

const MAIN: &str = "tests/fixtures/include/nginx.conf";

fn http(root: &[Directive]) -> &Directive {
    root.iter().find(|d| d.name == "http").expect("http block")
}

#[test]
fn includes_and_globs_are_expanded_in_place() {
    let cfg = load_file(Path::new(MAIN), &LoadOptions::default()).unwrap();
    let files: Vec<&str> = cfg.files.iter().map(|f| f.display.as_str()).collect();
    assert_eq!(
        files,
        vec![
            "tests/fixtures/include/nginx.conf",
            "tests/fixtures/include/mime.types",
            "tests/fixtures/include/conf.d/a.conf",
            "tests/fixtures/include/conf.d/b.conf",
            "tests/fixtures/include/snippets/headers.conf",
        ]
    );
    let names: Vec<&str> = http(&cfg.root)
        .children()
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(names, vec!["types", "server_tokens", "server", "server"]);

    let b = &http(&cfg.root).children()[3];
    let header = b
        .children()
        .iter()
        .find(|d| d.name == "add_header")
        .expect("snippet expanded inside server b");
    assert_eq!(
        cfg.files[header.file].display,
        "tests/fixtures/include/snippets/headers.conf"
    );
    assert_eq!(header.line, 1);
}

#[test]
fn include_problems_become_diagnostics() {
    let cfg = load_file(Path::new(MAIN), &LoadOptions::default()).unwrap();
    let messages: Vec<&str> = cfg.diagnostics.iter().map(|d| d.message.as_str()).collect();
    assert_eq!(cfg.diagnostics.len(), 3, "{messages:?}");
    assert!(cfg.diagnostics.iter().all(|d| d.rule == "include-error"));
    assert!(messages.iter().any(|m| m.contains("missing.conf")));
    assert!(messages.iter().any(|m| m.contains("variable")));
    assert!(messages.iter().any(|m| m.contains("cycle")));
}

#[test]
fn findings_point_into_included_files() {
    let cfg = load_file(Path::new(MAIN), &LoadOptions::default()).unwrap();
    let items = ngxlint::check(&cfg, &HashSet::new());
    let autoindex: Vec<(String, usize)> = items
        .iter()
        .filter(|i| i.rule == "autoindex")
        .map(|i| (i.path.clone(), i.line))
        .collect();
    assert_eq!(
        autoindex,
        vec![("tests/fixtures/include/conf.d/a.conf".to_string(), 5)]
    );
}

#[test]
fn includes_can_be_disabled() {
    let opts = LoadOptions {
        prefix: None,
        follow_includes: false,
    };
    let cfg = load_file(Path::new(MAIN), &opts).unwrap();
    assert_eq!(cfg.files.len(), 1);
    assert!(cfg.diagnostics.is_empty());
    let includes = http(&cfg.root)
        .children()
        .iter()
        .filter(|d| d.name == "include")
        .count();
    assert_eq!(includes, 4);
}

#[test]
fn prefix_option_changes_the_include_base() {
    let opts = LoadOptions {
        prefix: Some(PathBuf::from("tests/fixtures/include")),
        follow_includes: true,
    };
    let cfg = load_file(Path::new("tests/fixtures/include/conf.d/b.conf"), &opts).unwrap();
    assert!(cfg
        .files
        .iter()
        .any(|f| f.display == "tests/fixtures/include/snippets/headers.conf"));

    let cfg = load_file(
        Path::new("tests/fixtures/include/conf.d/b.conf"),
        &LoadOptions::default(),
    )
    .unwrap();
    assert!(cfg
        .diagnostics
        .iter()
        .any(|d| d.message.contains("not found")));
}

#[test]
fn missing_main_file_is_an_io_error() {
    assert!(load_file(
        Path::new("tests/fixtures/does-not-exist.conf"),
        &LoadOptions::default()
    )
    .is_err());
}

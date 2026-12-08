//! The privacy scan must finish on large text (GitHub metadata for a busy repository is
//! megabytes) and must report the right line numbers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::mpsc;
use std::time::Duration;

use repo_guard::policy::{Policy, privacy};

fn policy() -> Policy {
    Policy {
        private_words: vec!["acmecorp".into(), "zenith".into()],
        private_domains: vec!["corp.example.net".into()],
        ..Policy::default()
    }
}

#[test]
fn scan_of_megabytes_of_metadata_finishes_and_finds_the_hit() {
    // 20,000 lines of PR-like text (about 3 MB; the old scan hung above 400 KB), one hit at the end.
    let filler = "Merge pull request #42 from someone/feature-branch-with-a-long-slug: fix the build \
                  on CI (run 123456789) https://example.com/some-long-path/with-many-segments";
    let mut text = std::iter::repeat_n(filler, 20_000)
        .collect::<Vec<_>>()
        .join("\n");
    text.push_str("\nsee the zenith dashboard");
    let expected_line = 20_001;

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(privacy(&text, "GitHub metadata", &policy()));
    });
    let findings = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("privacy scan did not finish in 60 s")
        .expect("scan");
    let lines: Vec<(String, usize)> = findings.iter().map(|f| (f.rule.clone(), f.line)).collect();
    assert_eq!(lines, vec![("private-name".to_string(), expected_line)]);
}

#[test]
fn hits_keep_their_line_numbers() {
    let text = "clean\nacmecorp here\nclean\n\nmail ops@corp.example.net\n";
    let findings = privacy(text, "doc", &policy()).expect("scan");
    let lines: Vec<(String, usize)> = findings.iter().map(|f| (f.rule.clone(), f.line)).collect();
    assert_eq!(
        lines,
        vec![
            ("private-name".to_string(), 2),
            ("private-domain".to_string(), 5)
        ]
    );
}

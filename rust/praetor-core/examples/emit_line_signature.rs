//! Emit this crate's differential signatures on stdout, for the runner.
//!
//! `tests/differential/run_differential.py` shells out to this and compares the
//! result to the Python implementation's signature **and** to the committed
//! expectation. Three-way, because two implementations each checking themselves
//! against a file prove nothing about each other if one of them never ran.
//!
//! ⚠️ This is an `examples/` target, not a `[[bin]]`, on purpose: it is harness
//! machinery and must never be mistaken for a shipped scanner entry point. The
//! real CLI (`praetor`) still refuses to run — see `praetor/src/main.rs`.
//!
//! It reads compiled-in text fixtures and prints signatures. It does not open a
//! scan target, and there is no scan target. Nothing here widens the process or
//! target-I/O surface.
//!
//!     cargo run -q -p praetor-core --example emit_line_signature
//!
//! Output is seven lines, in the same `key value` shape as the committed
//! expectation files, so the runner parses one format rather than two:
//!
//!     cases 23
//!     signature 2:a;b 2:a;b 1:solo ...
//!     secrets_cases 25
//!     secrets_signature secrets|rule|path|line ...
//!     mcp_cases 53
//!     mcp_signature aisec|rule|path|line ...
//!     mcp_known_difference_cases 12

use praetor_core::{aisec, secrets, text};

/// The shared corpus. `include_str!`, so a renamed or deleted corpus is a build
/// error here — not an emitter that silently prints an empty signature that a
/// naive comparison would happily match against another empty signature.
const CORPUS: &str = include_str!("../../../references/differential/line-splitting.txt");
const SECRETS_CORPUS: &str = include_str!("../../../references/differential/secrets.tsv");
const MCP_CORPUS: &str = include_str!("../../../references/differential/mcp.jsonl");

fn main() {
    println!("cases {}", text::differential::cases(CORPUS).count());
    println!("signature {}", text::differential::signature(CORPUS));
    println!(
        "secrets_cases {}",
        secrets::differential::cases(SECRETS_CORPUS).len()
    );
    println!(
        "secrets_signature {}",
        secrets::differential::signature(SECRETS_CORPUS)
    );
    println!("mcp_cases {}", aisec::differential::cases(MCP_CORPUS).len());
    println!(
        "mcp_signature {}",
        aisec::differential::signature(MCP_CORPUS)
    );
    let known_difference = aisec::differential::known_difference_cases(MCP_CORPUS);
    for (label, path, manifest) in &known_difference {
        let findings = aisec::scan_mcp(manifest, path);
        if label == "lone-surrogate-two-key-merge"
            || label == "lone-surrogate-two-key-merge-txt"
        {
            if !findings.iter().any(|finding| {
                finding.rule_id == "mcp-manifest-unparsed"
                    && (finding.title
                        == "MCP manifest parsed; server entries may have merged"
                        || finding.snippet
                            == "lone surrogate in an object key was replaced; server entries may have merged")
            }) {
                eprintln!(
                    "known-difference case {label} did not emit the key-merge disclosure"
                );
                std::process::exit(1);
            }
            continue;
        }
        if findings.is_empty() {
            eprintln!(
                "known-difference case {label} returned no finding and no disclosure"
            );
            std::process::exit(1);
        }
    }
    println!("mcp_known_difference_cases {}", known_difference.len());
}

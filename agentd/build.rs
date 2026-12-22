//! `version` = CARGO_PKG_VERSION, plus "+<tag>" when HOROS_AGENTD_BUILD_TAG is set at compile time
//! (lets e2e build a distinct upgrade build). `const` string concatenation of an optional env var needs this.

fn main() {
    println!("cargo:rerun-if-env-changed=HOROS_AGENTD_BUILD_TAG");
    let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let version = match std::env::var("HOROS_AGENTD_BUILD_TAG") {
        Ok(tag) if !tag.is_empty() => format!("{base}+{tag}"),
        _ => base,
    };
    println!("cargo:rustc-env=HOROS_AGENTD_VERSION={version}");
}

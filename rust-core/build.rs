fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_OS");
    println!("cargo:rerun-if-env-changed=LUMA_DEFAULT_IROH_RELAY_URL");
    println!("cargo:rerun-if-env-changed=LUMA_DEFAULT_UDP_RELAY_ADDR");
    println!("cargo:rerun-if-env-changed=LUMA_DEFAULT_RELAY_TOKEN");
    println!("cargo:rerun-if-env-changed=LUMA_DEFAULT_RELAY_CA_PEM");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
    }

    // Inject local gitignored `state/relay_token` when `LUMA_DEFAULT_RELAY_TOKEN` is unset
    // (CI injects the encrypted secret directly via env var; source never embeds plaintext).
    let explicit_token = std::env::var("LUMA_DEFAULT_RELAY_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if explicit_token.is_none()
        && let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR")
    {
        let token_path = std::path::Path::new(&manifest_dir).join("../../state/relay_token");
        if token_path.parent().is_some_and(|p| p.is_dir()) {
            println!("cargo:rerun-if-changed={}", token_path.display());
            if let Ok(raw) = std::fs::read_to_string(&token_path) {
                let trimmed = raw.trim();
                if trimmed.contains(['\r', '\n']) {
                    println!(
                        "cargo:warning=ignoring multi-line state/relay_token at '{}'; expected a single-line token",
                        token_path.display()
                    );
                } else if !trimmed.is_empty() {
                    println!("cargo:rustc-env=LUMA_DEFAULT_RELAY_TOKEN={trimmed}");
                }
            }
        }
    }
}

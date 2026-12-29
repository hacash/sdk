fn main() {
    println!("cargo:rerun-if-env-changed=SDK_CODEC_REVISION");
    let revision = std::env::var("SDK_CODEC_REVISION")
        .unwrap_or_else(|_| format!("next-{}", env!("CARGO_PKG_VERSION")));
    println!("cargo:rustc-env=SDK_CODEC_REVISION={revision}");
}

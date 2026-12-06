fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    println!("cargo:rerun-if-env-changed=AI_NETWORK_GUARD_CI_TEST");

    #[cfg(windows)]
    {
        let mut resource = winres::WindowsResource::new();
        resource.set_icon("assets/app.ico");
        if std::env::var_os("AI_NETWORK_GUARD_CI_TEST").is_none() {
            resource.set_manifest_file("assets/app.manifest");
        }
        resource.compile().expect("embed Windows resources");
    }
}

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");

    #[cfg(windows)]
    {
        let mut resource = winres::WindowsResource::new();
        resource.set_icon("assets/app.ico");
        resource.set_manifest_file("assets/app.manifest");
        resource.compile().expect("embed Windows resources");
    }
}

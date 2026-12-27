fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=third_party/nmap/nmap-win32-slim.zip");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .set("FileDescription", "NetLantern")
            .set("ProductName", "NetLantern")
            .compile()
            .expect("could not embed the icon; the Windows SDK resource compiler is needed");
    }
}

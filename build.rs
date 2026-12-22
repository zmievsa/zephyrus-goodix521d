fn main() {
    let files = [
        "milan/goodix_otp.c",
        "milan/goodix_dac.c",
        "milan/milan_bridge.c",
    ];
    for f in &files {
        println!("cargo:rerun-if-changed={f}");
    }
    println!("cargo:rerun-if-changed=milan/goodix_types.h");
    println!("cargo:rerun-if-changed=milan/goodix_otp.h");
    println!("cargo:rerun-if-changed=milan/goodix_dac.h");
    println!("cargo:rerun-if-env-changed=G521D_NATIVE_LIBDIR");

    cc::Build::new()
        .files(&files)
        .include("milan")
        .flag("-std=c11")
        .flag("-Wall")
        .flag("-Wextra")
        .flag("-Werror")
        .opt_level(2)
        .compile("goodix_milan_bridge");

    let libdir = std::env::var("G521D_NATIVE_LIBDIR")
        .unwrap_or_else(|_| "/usr/local/lib/goodix521d".to_string());
    println!("cargo:rustc-link-search=native={libdir}");
    println!("cargo:rustc-link-lib=dylib=goodix521d-native");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{libdir}");
    println!("cargo:rustc-link-lib=m");
}

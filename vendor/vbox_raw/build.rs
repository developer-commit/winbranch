use std::path::PathBuf;
use std::{env, fs};

fn main() {
    bindgen_lib();
    link_lib();
    generate_errors();
}

fn bindgen_lib() {
    // Bindings were generated once from Oracle VirtualBox SDK 7.2.6 using
    // bindgen 0.72.1 and are checked into this fork.  Reusing them makes normal
    // builds independent from libclang and prevents accidental SDK drift.
    fs::copy("src/sys_lib_v7_2.rs", output().join("sys_lib.rs")).unwrap();
}

fn link_lib() {
    let c_dir = get_c_lib_dir();
    println!("bindgen_lib{:?}", c_dir);
    let c_dir = PathBuf::from(c_dir);
    let c_lib = c_dir.join("VBoxCAPIGlue.c");
    let src = [c_lib.to_str().unwrap()];
    let mut builder = cc::Build::new();
    let build = builder.files(src.iter()).include("include");
    build.compile("vboxapi");
}

fn generate_errors() {
    fs::copy("src/error_map_v7_2.rs", output().join("error_map.rs")).unwrap();
}
fn output() -> PathBuf {
    PathBuf::from(env::var("OUT_DIR").unwrap())
}
fn get_c_lib_dir() -> String {
    if cfg!(feature = "v7_2") {
        "vendor/vbox_7_2".to_string()
    } else if cfg!(feature = "v7_1") {
        "vendor/vbox_7_1".to_string()
    } else if cfg!(feature = "v7_0") {
        "vendor/vbox_7_0".to_string()
    } else if cfg!(feature = "v6_1") {
        "vendor/vbox_6_1".to_string()
    } else {
        "vendor/vbox_7_2".to_string()
    }
}

use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    const INDEX: &str = "static/index.html";
    println!("cargo:rerun-if-changed={INDEX}");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let html = fs::read(INDEX)?;
    fs::write(out.join("index.html.zst"), zstd::bulk::compress(&html, 19)?)
}

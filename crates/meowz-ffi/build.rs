use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=MEOWZ_SOURCE_SHA");
    let sha = std::env::var("MEOWZ_SOURCE_SHA").ok().or_else(|| {
        let result = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()?;
        if !result.status.success() {
            return None;
        }
        for key in ["HEAD", "logs/HEAD"] {
            if let Ok(path) = Command::new("git")
                .args(["rev-parse", "--path-format=absolute", "--git-path", key])
                .output()
            {
                if path.status.success() {
                    println!(
                        "cargo:rerun-if-changed={}",
                        String::from_utf8_lossy(&path.stdout).trim()
                    );
                }
            }
        }
        String::from_utf8(result.stdout)
            .ok()
            .map(|value| value.trim().to_owned())
    });
    let sha =
        sha.filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let short_sha = sha.as_deref().map_or("unknown", |value| &value[..7]);
    println!("cargo:rustc-env=MEOWZ_SHORT_SHA={short_sha}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-lib=c++abi");
        if cfg!(feature = "zerotier") {
            build_zerotier();
        }
    }
}

fn build_zerotier() {
    use std::{env, path::PathBuf};

    for var in ["ANDROID_NDK_HOME", "MEOW_ZT_ARCHIVE"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    println!("cargo:rerun-if-changed=native/zerotier");
    let abi = match env::var("TARGET").as_deref() {
        Ok("aarch64-linux-android") => "arm64-v8a",
        Ok("armv7-linux-androideabi") => "armeabi-v7a",
        Ok("x86_64-linux-android") => "x86_64",
        Ok("i686-linux-android") => "x86",
        target => panic!("unsupported Android target {target:?}"),
    };
    let ndk = PathBuf::from(env::var_os("ANDROID_NDK_HOME").expect("Android NDK path"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo build path")).join("zerotier");
    let mut configure = Command::new("cmake");
    configure
        .args(["-G", "Ninja", "-S", "native/zerotier", "-B"])
        .arg(&out);
    configure.arg(format!(
        "-DCMAKE_TOOLCHAIN_FILE={}",
        ndk.join("build/cmake/android.toolchain.cmake").display()
    ));
    configure.arg(format!("-DANDROID_ABI={abi}"));
    configure.args([
        "-DANDROID_PLATFORM=android-24",
        "-DANDROID_STL=c++_static",
        "-DCMAKE_BUILD_TYPE=Release",
    ]);
    if let Some(archive) = env::var_os("MEOW_ZT_ARCHIVE") {
        configure.arg(format!(
            "-DMEOW_ZT_ARCHIVE={}",
            PathBuf::from(archive).display()
        ));
    }
    run(&mut configure);
    let jobs = env::var("NUM_JOBS").unwrap_or_else(|_| "2".into());
    run(Command::new("cmake").arg("--build").arg(&out).args([
        "--target",
        "meowz_zerotier_client",
        "--parallel",
        &jobs,
    ]));
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=meowz_zerotier_client");
    println!("cargo:rustc-link-lib=static=meowz_zerotier_core");
}

fn run(command: &mut Command) {
    assert!(
        command.status().expect("launch ZeroTier build").success(),
        "ZeroTier build failed: {command:?}"
    );
}

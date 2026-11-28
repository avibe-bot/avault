fn main() {
    println!("cargo:rerun-if-changed=../../build-support/linux-link.rs");
    println!("cargo:rerun-if-env-changed=HOST");
    println!("cargo:rerun-if-env-changed=TARGET");

    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    // Cross cfg checks do not need host linker paths; the release Linux jobs are native.
    if target == host && target.contains("linux") {
        for var in [
            "PKG_CONFIG_PATH",
            "PKG_CONFIG_LIBDIR",
            "PKG_CONFIG_SYSROOT_DIR",
        ] {
            println!("cargo:rerun-if-env-changed={var}");
        }
        print_gcc_file_libdir("libatomic.a");
        print_gcc_file_libdir("libgcc.a");
        // Keep TPM/OpenSSL static so the CLI can start on hosts without tpm2-tss installed.
        for arg in [
            "-Wl,-Bstatic",
            "-Wl,--start-group",
            "-ltss2-esys",
            "-ltss2-sys",
            "-ltss2-tctildr",
            "-ltss2-tcti-device",
            "-ltss2-mu",
        ] {
            println!("cargo:rustc-link-arg={arg}");
        }
        // OpenSSL's private libraries depend on the distro build configuration.
        // Keep their order and search paths inside the same static archive group.
        print_static_crypto_flags();
        for arg in [
            "-latomic",
            "-lgcc",
            "-Wl,--end-group",
            "-Wl,-Bdynamic",
            "-lc",
        ] {
            println!("cargo:rustc-link-arg={arg}");
        }
    }
}

fn print_static_crypto_flags() {
    let output = std::process::Command::new("pkg-config")
        .env("PKG_CONFIG_ALLOW_SYSTEM_LIBS", "1")
        .args(["--static", "--libs", "libcrypto"])
        .output()
        .expect("failed to run pkg-config for libcrypto");
    if !output.status.success() {
        panic!(
            "pkg-config --static --libs libcrypto failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let flags = std::str::from_utf8(&output.stdout).expect("non-UTF-8 libcrypto flags");
    for arg in shlex::split(flags).expect("malformed libcrypto flags from pkg-config") {
        println!("cargo:rustc-link-arg={arg}");
    }
}

fn print_gcc_file_libdir(file: &str) {
    let output = std::process::Command::new("gcc")
        .arg(format!("-print-file-name={file}"))
        .output()
        .unwrap_or_else(|err| panic!("failed to run gcc for {file}: {err}"));
    if !output.status.success() {
        panic!(
            "gcc failed while locating {file}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let path = String::from_utf8(output.stdout)
        .unwrap_or_else(|err| panic!("gcc returned non-UTF-8 path for {file}: {err}"));
    let path = std::path::Path::new(path.trim());
    let libdir = path
        .parent()
        .unwrap_or_else(|| panic!("gcc did not return a path for {file}: {}", path.display()));
    println!("cargo:rustc-link-search=native={}", libdir.display());
}

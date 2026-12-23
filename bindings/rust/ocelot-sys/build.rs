use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct SimdTu {
    rel_path: &'static str,
    define: &'static str,
    flags: &'static [&'static str],
}

const X86_BASELINE_FLAGS: &[&str] = &[
    "-mno-mmx", "-mno-sse", "-mno-sse2", "-mno-ssse3", "-mno-sse4.1", "-mno-sse4.2",
    "-mno-avx", "-mno-avx2", "-mno-avx512f", "-mno-pclmul", "-mno-aes", "-mno-gfni",
    "-mno-vpclmulqdq", "-mno-vaes", "-mno-bmi", "-mno-bmi2", "-mno-lzcnt", "-mno-popcnt",
    "-mno-fma", "-mno-f16c", "-mno-movbe", "-mno-adx",
];

const X86_SIMD_TUS: &[SimdTu] = &[
    SimdTu {
        rel_path: "src/kernels/ocelot_kernels_ssse3.cpp",
        define: "OCELOT_HAS_KERNEL_SSSE3=1",
        flags: &[
            "-mssse3", "-mpclmul", "-mno-sse4.1", "-mno-sse4.2",
            "-mno-avx", "-mno-avx2", "-mno-avx512f",
            "-mno-aes", "-mno-gfni", "-mno-bmi", "-mno-bmi2",
            "-mno-lzcnt", "-mno-popcnt",
        ],
    },
    SimdTu {
        rel_path: "src/kernels/ocelot_sync_ssse3.cpp",
        define: "OCELOT_HAS_KERNEL_SYNC_SSSE3=1",
        flags: &[
            "-mssse3", "-mno-pclmul", "-mno-aes", "-mno-sse4.1", "-mno-sse4.2",
            "-mno-avx", "-mno-avx2", "-mno-avx512f", "-mno-gfni",
            "-mno-vaes", "-mno-vpclmulqdq",
            "-mno-bmi", "-mno-bmi2", "-mno-lzcnt", "-mno-popcnt",
        ],
    },
    SimdTu {
        rel_path: "src/kernels/ocelot_kernels_avx2.cpp",
        define: "OCELOT_HAS_KERNEL_AVX2=1",
        flags: &[
            "-mavx2", "-mpclmul", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
            "-mno-avx512f", "-mno-gfni", "-mno-vpclmulqdq", "-mno-vaes",
        ],
    },
    SimdTu {
        rel_path: "src/kernels/ocelot_kernels_avx2_gfni.cpp",
        define: "OCELOT_HAS_KERNEL_AVX2_GFNI=1",
        flags: &[
            "-mavx2", "-mpclmul", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
            "-mgfni", "-mvpclmulqdq", "-mvaes", "-mno-avx512f",
        ],
    },
    SimdTu {
        rel_path: "src/kernels/ocelot_kernels_avx512.cpp",
        define: "OCELOT_HAS_KERNEL_AVX512=1",
        flags: &[
            "-mavx512f", "-mavx512bw", "-mavx512vl", "-mavx512dq", "-mpclmul",
            "-mvpclmulqdq", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
            "-mno-gfni", "-mno-vaes",
        ],
    },
    SimdTu {
        rel_path: "src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp",
        define: "OCELOT_HAS_KERNEL_AVX512_GFNI_VAES=1",
        flags: &[
            "-mavx512f", "-mavx512bw", "-mavx512vl", "-mavx512dq", "-mpclmul",
            "-mvpclmulqdq", "-maes", "-mvaes", "-mgfni", "-mbmi", "-mbmi2",
            "-mlzcnt", "-mpopcnt",
        ],
    },
];

const ARM64_SIMD_TUS: &[SimdTu] = &[
    SimdTu {
        rel_path: "src/kernels/ocelot_kernels_neon_v80.cpp",
        define: "OCELOT_HAS_KERNEL_NEON_V80=1",
        flags: &["-march=armv8-a+simd+nocrypto"],
    },
    SimdTu {
        rel_path: "src/kernels/ocelot_kernels_neon_pmull.cpp",
        define: "OCELOT_HAS_KERNEL_NEON_PMULL=1",
        flags: &["-march=armv8-a+simd+crypto"],
    },
];

const WASM_SIMD_TUS: &[SimdTu] = &[SimdTu {
    rel_path: "src/kernels/ocelot_kernels_wasm_simd128.cpp",
    define: "OCELOT_HAS_KERNEL_WASM_SIMD128=1",
    flags: &["-msimd128"],
}];

fn emit_rerun_recursive(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            emit_rerun_recursive(&p);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if matches!(ext, "h" | "hpp" | "c" | "cpp") {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
    }
}

fn resolve_source_root(manifest_dir: &Path) -> PathBuf {
    if let Ok(explicit) = env::var("OCELOT_SRC_DIR") {
        let p = PathBuf::from(explicit);
        if p.join("include/ocelot.h").is_file() {
            return p.canonicalize().unwrap_or(p);
        }
    }
    for sub in ["_csrc", "native"] {
        let vendored = manifest_dir.join(sub);
        if vendored.join("include/ocelot.h").is_file() {
            return vendored.canonicalize().unwrap_or(vendored);
        }
    }
    if manifest_dir.parent().and_then(|p| p.file_name()) == Some(std::ffi::OsStr::new("package")) {
        panic!(
            "Bundled _csrc not found under {} during cargo package/publish verification. Run bindings/rust/stage_csrc.sh first.",
            manifest_dir.display()
        );
    }
    manifest_dir
        .join("../../..")
        .canonicalize()
        .expect("locate ocelot source root (set OCELOT_SRC_DIR or run bindings/rust/stage_csrc.sh)")
}

fn tool_exists(prog: &str) -> bool {
    Command::new(prog).arg("--version").output().is_ok()
}

fn resolve_cxx(target: &str, host: &str) -> (String, Option<String>) {
    let target_u = target.replace('-', "_");
    for key in [
        format!("CXX_{target_u}"),
        format!("CXX_{target}"),
        "TARGET_CXX".to_string(),
    ] {
        println!("cargo:rerun-if-env-changed={key}");
        if let Ok(val) = env::var(&key) {
            if !val.trim().is_empty() {
                return (val, None);
            }
        }
    }
    if target == host {
        if let Ok(val) = env::var("CXX") {
            if !val.trim().is_empty() {
                return (val, None);
            }
        }
        return ("c++".to_string(), None);
    }
    let gnu_cross = format!("{target}-g++");
    if tool_exists(&gnu_cross) {
        return (gnu_cross, None);
    }
    if let Ok(val) = env::var("CXX") {
        if !val.trim().is_empty() {
            let needs_target = val.contains("clang");
            return (val, needs_target.then(|| format!("--target={target}")));
        }
    }
    if tool_exists("clang++") {
        return ("clang++".to_string(), Some(format!("--target={target}")));
    }
    ("c++".to_string(), None)
}

fn resolve_ar(target: &str, host: &str) -> String {
    let target_u = target.replace('-', "_");
    for key in [
        format!("AR_{target_u}"),
        format!("AR_{target}"),
        "TARGET_AR".to_string(),
    ] {
        println!("cargo:rerun-if-env-changed={key}");
        if let Ok(val) = env::var(&key) {
            if !val.trim().is_empty() {
                return val;
            }
        }
    }
    if target != host {
        let gnu_ar = format!("{target}-ar");
        if tool_exists(&gnu_ar) {
            return gnu_ar;
        }
        if tool_exists("llvm-ar") {
            return "llvm-ar".to_string();
        }
    }
    env::var("AR").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "ar".to_string())
}

#[allow(clippy::too_many_arguments)]
fn compile_tu(
    cxx: &str,
    target_flag: Option<&str>,
    strict_werror: bool,
    src: &Path,
    obj: &Path,
    inc_dir: &Path,
    extra_defs: &[&str],
    isa_flags: &[&str],
) {
    let mut cmd = Command::new(cxx);
    if let Some(tf) = target_flag {
        cmd.arg(tf);
    }
    cmd.args([
        "-std=c++20",
        "-O3",
        "-DNDEBUG",
        "-fPIC",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Wvla",
        "-fstack-usage",
        "-fno-exceptions",
        "-fno-rtti",
        "-fno-lto",
        "-fvisibility=hidden",
        "-fvisibility-inlines-hidden",
        "-DOCELOT_BUILDING=1",
        "-DOCELOT_STATIC=1",
        "-DOCELOT_ENABLE_TEST_HOOKS=0",
    ]);
    if strict_werror {
        cmd.arg("-Werror");
    }
    for d in extra_defs {
        cmd.arg(format!("-D{d}"));
    }
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        match env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("macos" | "ios" | "tvos" | "watchos" | "visionos") => {
                cmd.args(["-mcpu=generic", "-mtune=apple-m1"]);
            }
            _ => {
                cmd.arg("-mno-outline-atomics");
            }
        }
    }
    cmd.args(isa_flags);
    cmd.arg(format!("-I{}", inc_dir.display()));
    cmd.arg("-c").arg(src).arg("-o").arg(obj);

    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn {cxx} for {}: {e}", src.display()));
    if !status.success() {
        panic!("C++ compilation failed for {}", src.display());
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=OCELOT_LIB_DIR");
    println!("cargo:rerun-if-env-changed=OCELOT_SRC_DIR");
    println!("cargo:rerun-if-env-changed=OCELOT_STRICT_WERROR");
    println!("cargo:rerun-if-env-changed=CXX");
    println!("cargo:rerun-if-env-changed=AR");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let target = env::var("TARGET").unwrap_or_default();
    let host = env::var("HOST").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();

    if let Ok(lib_dir) = env::var("OCELOT_LIB_DIR") {
        let lib_dir_path = Path::new(&lib_dir);
        println!("cargo:rustc-link-search=native={lib_dir}");
        if lib_dir_path.join("libocelot_static.a").is_file() {
            let archive = lib_dir_path.join("libocelot_static.a");
            println!("cargo:rerun-if-changed={}", archive.display());
            println!("cargo:rustc-link-lib=static=ocelot_static");
        } else if lib_dir_path.join("libocelot.a").is_file() || lib_dir_path.join("ocelot.lib").is_file() {
            let archive = lib_dir_path.join("libocelot.a");
            if archive.is_file() {
                println!("cargo:rerun-if-changed={}", archive.display());
            }
            println!("cargo:rustc-link-lib=static=ocelot");
        } else {
            for cand in ["libocelot.so.2", "libocelot.so", "libocelot.2.dylib", "libocelot.dylib", "ocelot.dll"] {
                let cp = lib_dir_path.join(cand);
                if cp.exists() {
                    println!("cargo:rerun-if-changed={}", cp.display());
                    break;
                }
            }
            println!("cargo:rustc-link-lib=dylib=ocelot");
        }
        if target_os == "windows" {
            println!("cargo:rustc-link-lib=bcrypt");
        } else if !target_arch.starts_with("wasm") {
            println!("cargo:rustc-link-lib=pthread");
        }
        return;
    }

    let repo_root = resolve_source_root(&manifest_dir);
    let inc_dir = repo_root.join("include");
    emit_rerun_recursive(&inc_dir);
    emit_rerun_recursive(&repo_root.join("src"));

    let (cxx, target_flag) = resolve_cxx(&target, &host);
    let ar = resolve_ar(&target, &host);
    let strict_werror = env::var("OCELOT_STRICT_WERROR").as_deref() == Ok("1");

    let obj_dir = out_dir.join("ocelot_objs");
    fs::create_dir_all(&obj_dir).expect("mkdir ocelot_objs");

    let simd_table: &[SimdTu] = match target_arch.as_str() {
        "x86_64" => X86_SIMD_TUS,
        "aarch64" => ARM64_SIMD_TUS,
        "wasm32" | "wasm64" => WASM_SIMD_TUS,
        _ => &[],
    };

    let mut dispatch_defs: Vec<&str> = Vec::new();
    let mut objs: Vec<PathBuf> = Vec::new();

    for tu in simd_table {
        let src = repo_root.join(tu.rel_path);
        if src.exists() {
            dispatch_defs.push(tu.define);
            let stem = src.file_stem().unwrap().to_str().unwrap();
            let obj = obj_dir.join(format!("{stem}.o"));
            compile_tu(
                &cxx,
                target_flag.as_deref(),
                strict_werror,
                &src,
                &obj,
                &inc_dir,
                &[],
                tu.flags,
            );
            objs.push(obj);
        }
    }

    let baseline_flags: &[&str] = match target_arch.as_str() {
        "x86_64" => X86_BASELINE_FLAGS,
        "aarch64" => &["-march=armv8-a+nosimd+nocrypto", "-mgeneral-regs-only"],
        "wasm32" | "wasm64" => &["-mno-simd128", "-mno-relaxed-simd"],
        _ => &[],
    };

    let core_sources = [
        "src/core/ocelot_dispatch.cpp",
        "src/core/ocelot_api.cpp",
        "src/core/ocelot_wire.cpp",
        "src/core/ocelot_slab_builder.cpp",
        "src/core/ocelot_peel_decoder.cpp",
        "src/core/ocelot_pinsketch.cpp",
        "src/core/ocelot_sync_prp.cpp",
        "src/core/ocelot_sync_arena.cpp",
        "src/core/ocelot_sync_ingest.cpp",
        "src/core/ocelot_sync_wire.cpp",
        "src/core/ocelot_sync_bch.cpp",
        "src/core/ocelot_sync_plane1.cpp",
        "src/core/ocelot_sync_plane2.cpp",
        "src/core/ocelot_sync_m4ri.cpp",
        "src/core/ocelot_sync_commit.cpp",
        "src/core/ocelot_sync_api.cpp",
        "src/core/ocelot_kv.cpp",
        "src/core/ocelot_page.cpp",
        "src/kernels/ocelot_kernels_scalar.cpp",
    ];

    for rel in core_sources {
        let src = repo_root.join(rel);
        if src.exists() {
            let stem = src.file_stem().unwrap().to_str().unwrap();
            let obj = obj_dir.join(format!("{stem}.o"));
            compile_tu(
                &cxx,
                target_flag.as_deref(),
                strict_werror,
                &src,
                &obj,
                &inc_dir,
                &dispatch_defs,
                baseline_flags,
            );
            objs.push(obj);
        }
    }

    let archive = out_dir.join("libocelot.a");
    let _ = fs::remove_file(&archive);
    let mut ar_cmd = Command::new(&ar);
    ar_cmd.arg("crus").arg(&archive);
    for obj in &objs {
        ar_cmd.arg(obj);
    }
    let ar_status = ar_cmd.status().unwrap_or_else(|e| panic!("failed to spawn {ar}: {e}"));
    if !ar_status.success() {
        panic!("{ar} failed creating {}", archive.display());
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=ocelot");
    if target_os == "windows" {
        println!("cargo:rustc-link-lib=bcrypt");
    } else if !target_arch.starts_with("wasm") && target_os != "android" {
        println!("cargo:rustc-link-lib=pthread");
    }
}

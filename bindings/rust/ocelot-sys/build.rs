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
            "-mssse3", "-mpclmul", "-mno-avx", "-mno-avx2", "-mno-avx512f",
            "-mno-aes", "-mno-gfni", "-mno-bmi", "-mno-bmi2",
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

fn compile_tu(
    cxx: &str,
    src: &Path,
    obj: &Path,
    inc_dir: &Path,
    extra_defs: &[&str],
    isa_flags: &[&str],
) {
    let mut cmd = Command::new(cxx);
    cmd.args([
        "-std=c++20",
        "-O3",
        "-DNDEBUG",
        "-fPIC",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Wvla",
        "-Werror",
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
    for d in extra_defs {
        cmd.arg(format!("-D{d}"));
    }
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        match env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("macos") => {
                cmd.args(["-mcpu=generic", "-mtune=apple-m1"]);
            }
            Ok("ios") => {}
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
    println!("cargo:rerun-if-env-changed=CXX");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir
        .join("../../..")
        .canonicalize()
        .expect("locate ocelot repo root");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();

    // Allow linking a pre-built library via OCELOT_LIB_DIR (supports CMake libocelot_static.a or libocelot.a)
    if let Ok(lib_dir) = env::var("OCELOT_LIB_DIR") {
        let lib_dir_path = Path::new(&lib_dir);
        println!("cargo:rustc-link-search=native={lib_dir}");
        let name = if lib_dir_path.join("libocelot_static.a").is_file() {
            "ocelot_static"
        } else {
            "ocelot"
        };
        let archive = lib_dir_path.join(format!("lib{name}.a"));
        if archive.is_file() {
            println!("cargo:rerun-if-changed={}", archive.display());
        }
        println!("cargo:rustc-link-lib=static={name}");
        if target_os == "macos" {
            println!("cargo:rustc-link-lib=c++");
        } else if target_os == "windows" {
            println!("cargo:rustc-link-lib=bcrypt");
        } else {
            println!("cargo:rustc-link-lib=stdc++");
        }
        return;
    }

    let inc_dir = repo_root.join("include");
    let tracked_headers = [
        "include/ocelot.h",
        "src/internal/ocelot_kernels.hpp",
        "src/internal/ocelot_q24_tables.hpp",
        "src/kernels/ocelot_generic_ingest_impl.hpp",
        "src/kernels/ocelot_arm64_ingest_impl.hpp",
        "src/kernels/ocelot_avx2_ingest_impl.hpp",
        "src/kernels/ocelot_avx512_ingest_impl.hpp",
        "src/core/ocelot_core_internal.hpp",
        "src/core/ocelot_gf64.hpp",
        "src/core/ocelot_sampler.hpp",
        "src/internal/ocelot_sync_tables.hpp",
        "src/internal/ocelot_sync_kernels.hpp",
        "src/internal/ocelot_sync_prp.hpp",
        "src/internal/ocelot_sync_arena.hpp",
        "src/internal/ocelot_sync_wire.hpp",
        "src/internal/ocelot_sync_plane1.hpp",
        "src/internal/ocelot_sync_plane2.hpp",
        "src/internal/ocelot_sync_internal.hpp",
        "src/kernels/ocelot_sync_aes_impl.hpp",
        "src/kernels/ocelot_sync_gf48_impl.hpp",
        "src/kernels/ocelot_sync_m4ri_impl.hpp",
        "src/kernels/ocelot_sync_generic_impl.hpp",
    ];
    for hdr in tracked_headers {
        println!("cargo:rerun-if-changed={}", repo_root.join(hdr).display());
    }

    let cxx = env::var("CXX").unwrap_or_else(|_| "c++".to_string());
    let obj_dir = out_dir.join("ocelot_objs");
    fs::create_dir_all(&obj_dir).expect("mkdir ocelot_objs");

    // Auto-detect optional per-TU SIMD kernels matching CMakeLists.txt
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
        println!("cargo:rerun-if-changed={}", src.display());
        if src.exists() {
            dispatch_defs.push(tu.define);
            let stem = src.file_stem().unwrap().to_str().unwrap();
            let obj = obj_dir.join(format!("{stem}.o"));
            compile_tu(&cxx, &src, &obj, &inc_dir, &[], tu.flags);
            objs.push(obj);
        }
    }

    // Core & scalar TUs compiled strictly with baseline ISA isolation flags!
    let baseline_flags: &[&str] = match target_arch.as_str() {
        "x86_64" => X86_BASELINE_FLAGS,
        "aarch64" if target_os != "macos" && target_os != "ios" => &[
            "-march=armv8-a+nosimd+nocrypto",
            "-mgeneral-regs-only",
        ],
        "aarch64" => &["-march=armv8-a+nosimd+nocrypto", "-mgeneral-regs-only"],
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
        "src/kernels/ocelot_kernels_scalar.cpp",
    ];

    for rel in core_sources {
        let src = repo_root.join(rel);
        println!("cargo:rerun-if-changed={}", src.display());
        if src.exists() {
            let stem = src.file_stem().unwrap().to_str().unwrap();
            let obj = obj_dir.join(format!("{stem}.o"));
            compile_tu(&cxx, &src, &obj, &inc_dir, &dispatch_defs, baseline_flags);
            objs.push(obj);
        }
    }

    let archive = out_dir.join("libocelot.a");
    let _ = fs::remove_file(&archive);
    let mut ar_cmd = Command::new("ar");
    ar_cmd.arg("crus").arg(&archive);
    for obj in &objs {
        ar_cmd.arg(obj);
    }
    let ar_status = ar_cmd.status().expect("failed to spawn ar");
    if !ar_status.success() {
        panic!("ar failed creating {}", archive.display());
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=ocelot");
    if target_os == "macos" {
        println!("cargo:rustc-link-lib=c++");
    } else if target_os == "windows" {
        println!("cargo:rustc-link-lib=bcrypt");
    } else {
        println!("cargo:rustc-link-lib=stdc++");
    }
}

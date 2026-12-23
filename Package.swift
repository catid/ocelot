// swift-tools-version: 5.9
// Ocelot (OCELOT_2.0) — Zero-Allocation SIMD Algebraic & Rateless Set, KV & Page Reconciliation
// SPDX-License-Identifier: BSD-3-Clause

import PackageDescription

let package = Package(
    name: "Ocelot",
    platforms: [
        .iOS(.v14),
        .macOS(.v11),
        .tvOS(.v14),
        .watchOS(.v7),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "Ocelot",
            targets: ["Ocelot"]
        ),
    ],
    targets: [
        .target(
            name: "Ocelot",
            path: ".",
            exclude: [
                "AGENTS.md",
                "BENCHMARKS.md",
                "CMakeLists.txt",
                "LICENSE",
                "PATENTS.md",
                "README.md",
                "bench",
                "bindings",
                "cmake",
                "code_math.md",
                "docs",
                "examples",
                "fuzz",
                "math.md",
                "math_details.md",
                "proofs",
                "results",
                "scripts",
                "src/kernels/ocelot_kernels_wasm_simd128.cpp",
                "tests",
            ],
            sources: [
                "src/core/ocelot_api.cpp",
                "src/core/ocelot_dispatch.cpp",
                "src/core/ocelot_kv.cpp",
                "src/core/ocelot_page.cpp",
                "src/core/ocelot_peel_decoder.cpp",
                "src/core/ocelot_pinsketch.cpp",
                "src/core/ocelot_slab_builder.cpp",
                "src/core/ocelot_sync_api.cpp",
                "src/core/ocelot_sync_arena.cpp",
                "src/core/ocelot_sync_bch.cpp",
                "src/core/ocelot_sync_commit.cpp",
                "src/core/ocelot_sync_ingest.cpp",
                "src/core/ocelot_sync_m4ri.cpp",
                "src/core/ocelot_sync_plane1.cpp",
                "src/core/ocelot_sync_plane2.cpp",
                "src/core/ocelot_sync_prp.cpp",
                "src/core/ocelot_sync_wire.cpp",
                "src/core/ocelot_wire.cpp",
                "src/kernels/ocelot_kernels_avx2.cpp",
                "src/kernels/ocelot_kernels_avx2_gfni.cpp",
                "src/kernels/ocelot_kernels_avx512.cpp",
                "src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp",
                "src/kernels/ocelot_kernels_neon_pmull.cpp",
                "src/kernels/ocelot_kernels_neon_v80.cpp",
                "src/kernels/ocelot_kernels_scalar.cpp",
                "src/kernels/ocelot_kernels_ssse3.cpp",
                "src/kernels/ocelot_sync_ssse3.cpp",
            ],
            publicHeadersPath: "include",
            cSettings: [
                .define("OCELOT_STATIC"),
                .define("OCELOT_BUILDING"),
                .define("OCELOT_SWIFTPM", to: "1"),
                .headerSearchPath("include"),
                .headerSearchPath("src"),
                .headerSearchPath("src/core"),
                .headerSearchPath("src/internal"),
                .headerSearchPath("src/kernels"),
            ],
            cxxSettings: [
                .define("OCELOT_STATIC"),
                .define("OCELOT_BUILDING"),
                .define("OCELOT_SWIFTPM", to: "1"),
                .headerSearchPath("include"),
                .headerSearchPath("src"),
                .headerSearchPath("src/core"),
                .headerSearchPath("src/internal"),
                .headerSearchPath("src/kernels"),
            ],
            linkerSettings: [
                .linkedLibrary("pthread", .when(platforms: [.linux])),
            ]
        ),
    ],
    cLanguageStandard: .c99,
    cxxLanguageStandard: .cxx20
)

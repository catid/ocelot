"""Self-contained per-TU ISA-isolated build for ocelot/_libocelot.so (exact 31 OCELOT_1.0 exports)."""
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import sysconfig

from setuptools import Extension, find_packages, setup
from setuptools.command.build_ext import build_ext

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent

X86_BASELINE_FLAGS = [
    "-mno-mmx", "-mno-sse", "-mno-sse2", "-mno-ssse3", "-mno-sse4.1", "-mno-sse4.2",
    "-mno-avx", "-mno-avx2", "-mno-avx512f", "-mno-pclmul", "-mno-aes", "-mno-gfni",
    "-mno-vpclmulqdq", "-mno-vaes", "-mno-bmi", "-mno-bmi2", "-mno-lzcnt", "-mno-popcnt",
    "-mno-fma", "-mno-f16c", "-mno-movbe", "-mno-adx",
]

X86_SIMD_TUS = [
    (
        "src/kernels/ocelot_kernels_ssse3.cpp",
        "OCELOT_HAS_KERNEL_SSSE3=1",
        ["-mssse3", "-mpclmul", "-mno-avx", "-mno-avx2", "-mno-avx512f",
         "-mno-aes", "-mno-gfni", "-mno-bmi", "-mno-bmi2"],
    ),
    (
        "src/kernels/ocelot_kernels_avx2.cpp",
        "OCELOT_HAS_KERNEL_AVX2=1",
        ["-mavx2", "-mpclmul", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
         "-mno-avx512f", "-mno-gfni", "-mno-vpclmulqdq", "-mno-vaes"],
    ),
    (
        "src/kernels/ocelot_kernels_avx2_gfni.cpp",
        "OCELOT_HAS_KERNEL_AVX2_GFNI=1",
        ["-mavx2", "-mpclmul", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
         "-mgfni", "-mvpclmulqdq", "-mvaes", "-mno-avx512f"],
    ),
    (
        "src/kernels/ocelot_kernels_avx512.cpp",
        "OCELOT_HAS_KERNEL_AVX512=1",
        ["-mavx512f", "-mavx512bw", "-mavx512vl", "-mavx512dq", "-mpclmul",
         "-mvpclmulqdq", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
         "-mno-gfni", "-mno-vaes"],
    ),
    (
        "src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp",
        "OCELOT_HAS_KERNEL_AVX512_GFNI_VAES=1",
        ["-mavx512f", "-mavx512bw", "-mavx512vl", "-mavx512dq", "-mpclmul",
         "-mvpclmulqdq", "-maes", "-mvaes", "-mgfni", "-mbmi", "-mbmi2",
         "-mlzcnt", "-mpopcnt"],
    ),
]

ARM64_SIMD_TUS = [
    ("src/kernels/ocelot_kernels_neon_v80.cpp", "OCELOT_HAS_KERNEL_NEON_V80=1", ["-march=armv8-a+simd+nocrypto"]),
    ("src/kernels/ocelot_kernels_neon_pmull.cpp", "OCELOT_HAS_KERNEL_NEON_PMULL=1", ["-march=armv8-a+simd+crypto"]),
]

WASM_SIMD_TUS = [
    ("src/kernels/ocelot_kernels_wasm_simd128.cpp", "OCELOT_HAS_KERNEL_WASM_SIMD128=1", ["-msimd128"]),
]

CORE_SOURCES = [
    "src/core/ocelot_dispatch.cpp",
    "src/core/ocelot_api.cpp",
    "src/core/ocelot_wire.cpp",
    "src/core/ocelot_slab_builder.cpp",
    "src/core/ocelot_peel_decoder.cpp",
    "src/core/ocelot_pinsketch.cpp",
    "src/kernels/ocelot_kernels_scalar.cpp",
]


class BuildOcelotShared(build_ext):
    def _build_py_mt(self, ext):
        cc = os.environ.get("CC", "cc")
        arch = os.environ.get("OCELOT_TARGET_ARCH", platform.machine()).lower()
        out_path = pathlib.Path(self.get_ext_fullpath(ext.name)).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        src = HERE / "ocelot" / "_py_mt.c"
        inc_dirs = []
        for key in ("include", "platinclude"):
            p = sysconfig.get_path(key)
            if p and p not in inc_dirs:
                inc_dirs.append(p)
        cmd = [
            cc,
            "-std=c11",
            "-O3",
            "-DNDEBUG",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Wvla",
            "-Werror",
            "-fno-lto",
            "-fvisibility=hidden",
            "-pthread",
            "-shared",
        ]
        if arch in ("x86_64", "amd64"):
            cmd.extend(X86_BASELINE_FLAGS)
        elif arch in ("aarch64", "arm64"):
            cmd.extend(["-march=armv8-a+nosimd+nocrypto", "-mgeneral-regs-only"])
        if sys.platform == "darwin":
            cmd.extend(["-undefined", "dynamic_lookup"])
        cmd.append(f"-I{REPO_ROOT / 'include'}")
        for inc in inc_dirs:
            cmd.append(f"-I{inc}")
        cmd.extend([str(src), "-o", str(out_path)])
        subprocess.run(cmd, check=True)

    def build_extension(self, ext):
        if ext.name == "ocelot._py_mt":
            self._build_py_mt(ext)
            return
        cxx = os.environ.get("CXX", "c++")
        arch = os.environ.get("OCELOT_TARGET_ARCH", platform.machine()).lower()
        is_x86 = arch in ("x86_64", "amd64")
        is_arm64 = arch in ("aarch64", "arm64")
        is_wasm = arch.startswith("wasm")

        out_path = pathlib.Path(self.get_ext_fullpath(ext.name)).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        obj_dir = pathlib.Path(self.build_temp).resolve() / "ocelot_objs"
        if obj_dir.exists():
            shutil.rmtree(obj_dir)
        obj_dir.mkdir(parents=True, exist_ok=True)

        common = [
            "-std=c++20", "-O3", "-DNDEBUG", "-fPIC",
            "-Wall", "-Wextra", "-Wpedantic", "-Wvla",
            "-fno-exceptions", "-fno-rtti", "-fno-lto",
            "-fvisibility=hidden", "-fvisibility-inlines-hidden",
            "-DOCELOT_BUILDING=1", "-DOCELOT_DLL=1", "-DOCELOT_ENABLE_TEST_HOOKS=0",
            f"-I{REPO_ROOT / 'include'}",
        ]

        if is_x86:
            simd_table = X86_SIMD_TUS
            baseline_flags = X86_BASELINE_FLAGS
        elif is_arm64:
            simd_table = ARM64_SIMD_TUS
            baseline_flags = ["-march=armv8-a+nosimd+nocrypto", "-mgeneral-regs-only"]
        elif is_wasm:
            simd_table = WASM_SIMD_TUS
            baseline_flags = []
        else:
            simd_table = []
            baseline_flags = []

        objs = []
        dispatch_defs = []

        for rel, define, isa_flags in simd_table:
            src = REPO_ROOT / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.o"
                subprocess.run([cxx, *common, *isa_flags, "-c", str(src), "-o", str(obj)], check=True)
                objs.append(str(obj))
                dispatch_defs.append(f"-D{define}")

        for rel in CORE_SOURCES:
            src = REPO_ROOT / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.o"
                subprocess.run(
                    [cxx, *common, *baseline_flags, *dispatch_defs, "-c", str(src), "-o", str(obj)],
                    check=True,
                )
                objs.append(str(obj))

        link_cmd = [cxx, "-shared", "-fno-lto", "-fvisibility=hidden"]
        version_script = REPO_ROOT / "cmake" / "ocelot.map"
        if sys.platform.startswith("linux"):
            if not version_script.is_file():
                raise RuntimeError(f"missing required version script: {version_script}")
            link_cmd.extend([f"-Wl,--version-script={version_script}", "-Wl,-Bsymbolic"])
        link_cmd.extend(objs)
        if sys.platform == "win32":
            link_cmd.append("-lbcrypt")
        link_cmd.extend(["-o", str(out_path)])
        subprocess.run(link_cmd, check=True)


setup(
    packages=find_packages(include=["ocelot*"]),
    ext_modules=[
        Extension("ocelot._libocelot", sources=[]),
        Extension("ocelot._py_mt", sources=["ocelot/_py_mt.c"]),
    ],
    cmdclass={"build_ext": BuildOcelotShared},
)

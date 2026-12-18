"""Self-contained per-TU ISA-isolated build for ocelot/_libocelot and ocelot/_py_mt (exact 31 OCELOT_1.0 exports)."""
import os
import pathlib
import platform
import shlex
import shutil
import subprocess
import sys
import sysconfig

from setuptools import Extension, find_packages, setup
from setuptools.command.build_ext import build_ext
from setuptools.command.sdist import sdist as _sdist

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
BUNDLED_ROOT = HERE / "_ocelot_native"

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
        [],
    ),
    (
        "src/kernels/ocelot_kernels_avx2.cpp",
        "OCELOT_HAS_KERNEL_AVX2=1",
        ["-mavx2", "-mpclmul", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
         "-mno-avx512f", "-mno-gfni", "-mno-vpclmulqdq", "-mno-vaes"],
        ["/arch:AVX2"],
    ),
    (
        "src/kernels/ocelot_kernels_avx2_gfni.cpp",
        "OCELOT_HAS_KERNEL_AVX2_GFNI=1",
        ["-mavx2", "-mpclmul", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
         "-mgfni", "-mvpclmulqdq", "-mvaes", "-mno-avx512f"],
        ["/arch:AVX2"],
    ),
    (
        "src/kernels/ocelot_kernels_avx512.cpp",
        "OCELOT_HAS_KERNEL_AVX512=1",
        ["-mavx512f", "-mavx512bw", "-mavx512vl", "-mavx512dq", "-mpclmul",
         "-mvpclmulqdq", "-maes", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt",
         "-mno-gfni", "-mno-vaes"],
        ["/arch:AVX512"],
    ),
    (
        "src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp",
        "OCELOT_HAS_KERNEL_AVX512_GFNI_VAES=1",
        ["-mavx512f", "-mavx512bw", "-mavx512vl", "-mavx512dq", "-mpclmul",
         "-mvpclmulqdq", "-maes", "-mvaes", "-mgfni", "-mbmi", "-mbmi2",
         "-mlzcnt", "-mpopcnt"],
        ["/arch:AVX512"],
    ),
]

ARM64_SIMD_TUS = [
    ("src/kernels/ocelot_kernels_neon_v80.cpp", "OCELOT_HAS_KERNEL_NEON_V80=1", ["-march=armv8-a+simd+nocrypto"], []),
    ("src/kernels/ocelot_kernels_neon_pmull.cpp", "OCELOT_HAS_KERNEL_NEON_PMULL=1", ["-march=armv8-a+simd+crypto"], []),
]

WASM_SIMD_TUS = [
    ("src/kernels/ocelot_kernels_wasm_simd128.cpp", "OCELOT_HAS_KERNEL_WASM_SIMD128=1", ["-msimd128"], []),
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


def _resolve_native_root() -> pathlib.Path:
    if (BUNDLED_ROOT / "include" / "ocelot.h").is_file():
        return BUNDLED_ROOT
    if (REPO_ROOT / "include" / "ocelot.h").is_file():
        return REPO_ROOT
    raise RuntimeError("unable to locate native ocelot sources (neither _ocelot_native nor repository root found)")


def _darwin_arch_info() -> tuple:
    if sys.platform != "darwin":
        return [], set()
    raw = os.environ.get("ARCHFLAGS", "").strip()
    if not raw:
        return [], set()
    toks = shlex.split(raw)
    flags = []
    archs = set()
    i = 0
    while i < len(toks):
        if toks[i] == "-arch" and i + 1 < len(toks):
            arch_name = toks[i + 1].lower()
            flags.extend(["-arch", toks[i + 1]])
            archs.add(arch_name)
            i += 2
        else:
            i += 1
    return flags, archs


def _win_python_link_args() -> list:
    args = []
    lib_dirs = []
    for cand in (
        pathlib.Path(sys.base_prefix) / "libs",
        pathlib.Path(sys.prefix) / "libs",
        pathlib.Path(sysconfig.get_config_var("LIBDIR") or "") if sysconfig.get_config_var("LIBDIR") else None,
    ):
        if cand and cand.is_dir() and str(cand) not in lib_dirs:
            lib_dirs.append(str(cand))
    for d in lib_dirs:
        args.append(f"-L{d}")
    py_nodot = f"python{sys.version_info.major}{sys.version_info.minor}"
    args.append(f"-l{py_nodot}")
    return args


class SdistWithNative(_sdist):
    """Stage native headers, sources, and version script inside sdist so tarballs build standalone [R3-P1-12]."""

    def run(self):
        created_bundle = False
        if not BUNDLED_ROOT.exists() and (REPO_ROOT / "include" / "ocelot.h").is_file():
            created_bundle = True
            (BUNDLED_ROOT / "include").mkdir(parents=True, exist_ok=True)
            (BUNDLED_ROOT / "cmake").mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / "include" / "ocelot.h", BUNDLED_ROOT / "include" / "ocelot.h")
            shutil.copy2(REPO_ROOT / "cmake" / "ocelot.map", BUNDLED_ROOT / "cmake" / "ocelot.map")
            for sub in ("core", "internal", "kernels"):
                src_sub = REPO_ROOT / "src" / sub
                dst_sub = BUNDLED_ROOT / "src" / sub
                if src_sub.is_dir():
                    shutil.copytree(
                        src_sub,
                        dst_sub,
                        ignore=shutil.ignore_patterns(".*", "__pycache__", "*.o", "*.obj"),
                    )
        try:
            super().run()
        finally:
            if created_bundle and BUNDLED_ROOT.exists():
                shutil.rmtree(BUNDLED_ROOT, ignore_errors=True)


class BuildOcelotShared(build_ext):
    def _compiler_driver_kind(self) -> str:
        """Distinguish MSVC cl.exe, clang-cl, and GNU/Clang drivers on Windows [P2-16]."""
        if sys.platform != "win32":
            return "gnu"
        raw = os.environ.get("CXX") or os.environ.get("CC") or ""
        exe = pathlib.Path(shlex.split(raw)[0]).name.lower() if raw.strip() else ""
        if "clang-cl" in exe:
            return "clang-cl"
        if any(g in exe for g in ("g++", "gcc", "clang")):
            return "gnu"
        if getattr(self.compiler, "compiler_type", "") == "msvc":
            return "msvc"
        return "gnu"

    def _resolve_msvc_cl(self, default_bin: str) -> str:
        if hasattr(self.compiler, "initialized") and not self.compiler.initialized:
            self.compiler.initialize()
        cc_attr = getattr(self.compiler, "cc", None)
        if cc_attr and "CXX" not in os.environ and "CC" not in os.environ:
            return cc_attr
        return os.environ.get("CXX", os.environ.get("CC", default_bin))

    def _build_py_mt(self, ext):
        native_root = _resolve_native_root()
        enable_hooks = "1" if os.environ.get("OCELOT_PY_ENABLE_TEST_HOOKS") == "1" else "0"
        drv = self._compiler_driver_kind()
        if drv in ("msvc", "clang-cl"):
            ext.include_dirs = [str(native_root / "include")]
            c_args = ["/std:c11", "/O2", "/DNDEBUG", "/W4", f"/DOCELOT_PY_ENABLE_TEST_HOOKS={enable_hooks}"]
            if drv == "msvc":
                c_args.append("/experimental:c11atomics")
            ext.extra_compile_args = c_args
            super().build_extension(ext)
            return

        cc = os.environ.get("CC", "gcc" if sys.platform == "win32" else "cc")
        darwin_flags, darwin_archs = _darwin_arch_info()
        if len(darwin_archs) > 1:
            arch = "universal2"
        elif len(darwin_archs) == 1:
            arch = next(iter(darwin_archs))
        else:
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
            f"-DOCELOT_PY_ENABLE_TEST_HOOKS={enable_hooks}",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Wvla",
            "-Werror",
            "-fno-lto",
            "-fvisibility=hidden",
            "-shared",
            *darwin_flags,
        ]
        if sys.platform != "win32":
            cmd.extend(["-fPIC", "-pthread"])
        if arch in ("x86_64", "amd64"):
            cmd.extend(X86_BASELINE_FLAGS)
        elif arch in ("aarch64", "arm64"):
            cmd.extend(["-march=armv8-a+nosimd+nocrypto", "-mgeneral-regs-only"])
        if sys.platform == "darwin":
            cmd.extend(["-undefined", "dynamic_lookup"])
        cmd.append(f"-I{native_root / 'include'}")
        for inc in inc_dirs:
            cmd.append(f"-I{inc}")
        cmd.append(str(src))
        if sys.platform == "win32":
            cmd.extend(_win_python_link_args())
        cmd.extend(["-o", str(out_path)])
        subprocess.run(cmd, check=True)

    def _build_libocelot_msvc(
        self,
        native_root: pathlib.Path,
        out_path: pathlib.Path,
        obj_dir: pathlib.Path,
        is_x86: bool,
        is_arm64: bool,
        is_clang_cl: bool,
    ):
        cl = self._resolve_msvc_cl("clang-cl.exe" if is_clang_cl else "cl.exe")
        common = [
            "/nologo", "/std:c++20", "/O2", "/DNDEBUG", "/MD", "/EHs-c-", "/GR-", "/W4",
            "/DOCELOT_BUILDING=1", "/DOCELOT_DLL=1", "/DOCELOT_ENABLE_TEST_HOOKS=0",
            f"/I{native_root / 'include'}",
        ]
        simd_table = X86_SIMD_TUS if is_x86 else (ARM64_SIMD_TUS if is_arm64 else [])
        objs = []
        dispatch_defs = []
        for rel, define, gnu_flags, msvc_flags in simd_table:
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.obj"
                tu_flags = [f"-clang:{f}" for f in gnu_flags] if is_clang_cl else msvc_flags
                subprocess.run([cl, *common, *tu_flags, "/c", str(src), f"/Fo{obj}"], check=True)
                objs.append(str(obj))
                dispatch_defs.append(f"/D{define}")
        base_flags = [f"-clang:{f}" for f in X86_BASELINE_FLAGS] if (is_clang_cl and is_x86) else []
        for rel in CORE_SOURCES:
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.obj"
                subprocess.run([cl, *common, *base_flags, *dispatch_defs, "/c", str(src), f"/Fo{obj}"], check=True)
                objs.append(str(obj))
        subprocess.run([cl, "/nologo", "/LD", *objs, "bcrypt.lib", f"/Fe{out_path}"], check=True)

    def build_extension(self, ext):
        if ext.name == "ocelot._py_mt":
            self._build_py_mt(ext)
            return
        if ext.name != "ocelot._libocelot":
            super().build_extension(ext)
            return

        native_root = _resolve_native_root()
        darwin_flags, darwin_archs = _darwin_arch_info()
        if len(darwin_archs) > 1:
            arch = "universal2"
        elif len(darwin_archs) == 1:
            arch = next(iter(darwin_archs))
        else:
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

        drv = self._compiler_driver_kind()
        if drv in ("msvc", "clang-cl"):
            self._build_libocelot_msvc(native_root, out_path, obj_dir, is_x86, is_arm64, drv == "clang-cl")
            return

        cxx = os.environ.get("CXX", "g++" if sys.platform != "darwin" else "clang++")
        common = [
            "-std=c++20", "-O3", "-DNDEBUG",
            "-Wall", "-Wextra", "-Wpedantic", "-Wvla",
            "-fno-exceptions", "-fno-rtti", "-fno-lto",
            "-fvisibility=hidden", "-fvisibility-inlines-hidden",
            "-DOCELOT_BUILDING=1", "-DOCELOT_DLL=1", "-DOCELOT_ENABLE_TEST_HOOKS=0",
            f"-I{native_root / 'include'}",
            *darwin_flags,
        ]
        if sys.platform != "win32":
            common.append("-fPIC")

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

        for rel, define, isa_flags, _msvc_flags in simd_table:
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.o"
                subprocess.run([cxx, *common, *isa_flags, "-c", str(src), "-o", str(obj)], check=True)
                objs.append(str(obj))
                dispatch_defs.append(f"-D{define}")

        for rel in CORE_SOURCES:
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.o"
                subprocess.run(
                    [cxx, *common, *baseline_flags, *dispatch_defs, "-c", str(src), "-o", str(obj)],
                    check=True,
                )
                objs.append(str(obj))

        link_cmd = [cxx, "-shared", "-fno-lto", "-fvisibility=hidden", *darwin_flags]
        version_script = native_root / "cmake" / "ocelot.map"
        if sys.platform.startswith("linux"):
            if not version_script.is_file():
                raise RuntimeError(f"missing required version script: {version_script}")
            link_cmd.extend([f"-Wl,--version-script={version_script}", "-Wl,-Bsymbolic"])
        link_cmd.extend(objs)
        if sys.platform == "win32":
            link_cmd.append("-lbcrypt")
        elif not sys.platform.startswith("darwin"):
            link_cmd.append("-pthread")
        link_cmd.extend(["-o", str(out_path)])
        subprocess.run(link_cmd, check=True)


setup(
    packages=find_packages(include=["ocelot*"]),
    ext_modules=[
        Extension("ocelot._libocelot", sources=[]),
        Extension("ocelot._py_mt", sources=["ocelot/_py_mt.c"]),
    ],
    cmdclass={
        "build_ext": BuildOcelotShared,
        "sdist": SdistWithNative,
    },
)

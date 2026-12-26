"""Self-contained per-TU ISA-isolated build for ocelot/_libocelot and ocelot/_py_mt (exact 80 OCELOT_2.0 / OCELOT_2.1 exports)."""
import os
import pathlib
import platform
import shlex
import shutil
import subprocess
import sys
import sysconfig
from concurrent.futures import ThreadPoolExecutor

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
        ["-mssse3", "-mpclmul", "-mno-sse4.1", "-mno-sse4.2", "-mno-avx", "-mno-avx2", "-mno-avx512f",
         "-mno-aes", "-mno-gfni", "-mno-bmi", "-mno-bmi2", "-mno-lzcnt", "-mno-popcnt"],
        [],
    ),
    (
        "src/kernels/ocelot_sync_ssse3.cpp",
        "OCELOT_HAS_KERNEL_SYNC_SSSE3=1",
        ["-mssse3", "-mno-pclmul", "-mno-aes", "-mno-sse4.1", "-mno-sse4.2",
         "-mno-avx", "-mno-avx2", "-mno-avx512f", "-mno-gfni",
         "-mno-vaes", "-mno-vpclmulqdq",
         "-mno-bmi", "-mno-bmi2", "-mno-lzcnt", "-mno-popcnt"],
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
]


def _is_bundle_complete(root: pathlib.Path) -> bool:
    if not (root / "include" / "ocelot.h").is_file() or not (root / "cmake" / "ocelot.map").is_file():
        return False
    return all((root / rel).is_file() for rel in CORE_SOURCES)


def _resolve_native_root() -> pathlib.Path:
    if _is_bundle_complete(BUNDLED_ROOT):
        return BUNDLED_ROOT
    if _is_bundle_complete(REPO_ROOT):
        return REPO_ROOT
    raise RuntimeError("unable to locate complete native ocelot sources (neither _ocelot_native nor repository root found)")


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
    """Stage native headers, sources, and version script inside sdist so tarballs build standalone [R3-P1-12, R4-P2-08]."""

    def run(self):
        created_bundle = False
        try:
            if not _is_bundle_complete(BUNDLED_ROOT):
                if not _is_bundle_complete(REPO_ROOT):
                    raise RuntimeError("cannot create sdist without complete repository or pre-staged _ocelot_native sources")
                created_bundle = True
                if BUNDLED_ROOT.exists():
                    shutil.rmtree(BUNDLED_ROOT)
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
                if not _is_bundle_complete(BUNDLED_ROOT):
                    raise RuntimeError("staged _ocelot_native bundle is incomplete")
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

    def _resolve_msvc_cl_cmd(self, default_bin: str, prefer_c: bool = False) -> list:
        env_raw = (os.environ.get("CC") or os.environ.get("CXX") or "") if prefer_c else (
            os.environ.get("CXX") or os.environ.get("CC") or ""
        )
        if env_raw.strip():
            return shlex.split(env_raw, posix=False)
        if hasattr(self.compiler, "initialized") and not self.compiler.initialized:
            self.compiler.initialize()
        cc_attr = getattr(self.compiler, "cc", None)
        if cc_attr:
            return [cc_attr]
        return [default_bin]

    def _win_msvc_python_libs(self) -> list:
        args = []
        for cand in (
            pathlib.Path(sys.base_prefix) / "libs",
            pathlib.Path(sys.prefix) / "libs",
            pathlib.Path(sysconfig.get_config_var("LIBDIR") or "") if sysconfig.get_config_var("LIBDIR") else None,
        ):
            if cand and cand.is_dir():
                flag = f"/LIBPATH:{cand}"
                if flag not in args:
                    args.append(flag)
        py_lib = f"python{sys.version_info.major}{sys.version_info.minor}.lib"
        args.append(py_lib)
        return args

    def _build_py_mt_gnu_single_arch(
        self,
        cc_cmd: list,
        native_root: pathlib.Path,
        src: pathlib.Path,
        out_path: pathlib.Path,
        inc_dirs: list,
        enable_hooks: str,
        arch: str,
        arch_flags: list,
    ) -> None:
        cmd = [
            *cc_cmd,
            "-std=c11",
            "-O3",
            "-DNDEBUG",
            f"-DOCELOT_PY_ENABLE_TEST_HOOKS={enable_hooks}",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Wvla",
            "-Werror",
            "-fstack-usage",
            "-fno-lto",
            "-fvisibility=hidden",
            "-shared",
            *arch_flags,
        ]
        if sys.platform != "win32":
            cmd.extend(["-fPIC", "-pthread"])
        if arch in ("x86_64", "amd64"):
            cmd.extend(X86_BASELINE_FLAGS)
        elif arch in ("aarch64", "arm64"):
            if sys.platform == "darwin":
                cmd.extend(["-mcpu=generic", "-mtune=apple-m1"])
            cmd.extend(["-march=armv8-a+nosimd+nocrypto", "-mgeneral-regs-only"])
            if sys.platform != "darwin":
                cmd.append("-mno-outline-atomics")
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

    def _build_py_mt(self, ext):
        native_root = _resolve_native_root()
        enable_hooks = "1" if os.environ.get("OCELOT_PY_ENABLE_TEST_HOOKS") == "1" else "0"
        out_path = pathlib.Path(self.get_ext_fullpath(ext.name)).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        src = HERE / "ocelot" / "_py_mt.c"
        inc_dirs = []
        for key in ("include", "platinclude"):
            p = sysconfig.get_path(key)
            if p and p not in inc_dirs:
                inc_dirs.append(p)

        drv = self._compiler_driver_kind()
        if drv in ("msvc", "clang-cl"):
            is_clang_cl = (drv == "clang-cl")
            cl_cmd = self._resolve_msvc_cl_cmd("clang-cl.exe" if is_clang_cl else "cl.exe", prefer_c=True)
            arch = os.environ.get("OCELOT_TARGET_ARCH", platform.machine()).lower()
            obj_dir = pathlib.Path(self.build_temp).resolve() / "py_mt_objs"
            obj_dir.mkdir(parents=True, exist_ok=True)
            obj_file = obj_dir / "_py_mt.obj"
            c_args = [
                "/nologo", "/std:c11", "/O2", "/DNDEBUG", "/MD", "/W4",
                f"/DOCELOT_PY_ENABLE_TEST_HOOKS={enable_hooks}",
                f"/I{native_root / 'include'}",
            ]
            if not is_clang_cl:
                c_args.append("/experimental:c11atomics")
            elif arch in ("x86_64", "amd64"):
                c_args.extend([f"-clang:{f}" for f in X86_BASELINE_FLAGS])
            elif arch in ("aarch64", "arm64"):
                c_args.extend(["-clang:-march=armv8-a+nosimd+nocrypto", "-clang:-mgeneral-regs-only", "-clang:-mno-outline-atomics"])
            for inc in inc_dirs:
                c_args.append(f"/I{inc}")
            subprocess.run([*cl_cmd, *c_args, "/c", str(src), f"/Fo{obj_file}"], check=True)
            subprocess.run(
                [*cl_cmd, "/nologo", "/LD", str(obj_file), f"/Fe{out_path}", "/link", *self._win_msvc_python_libs()],
                check=True,
            )
            return

        cc_raw = os.environ.get("CC", "gcc" if sys.platform == "win32" else "cc")
        cc_cmd = shlex.split(cc_raw) if cc_raw.strip() else ["cc"]
        darwin_flags, darwin_archs = _darwin_arch_info()
        if len(darwin_archs) > 1:
            slice_dir = pathlib.Path(self.build_temp).resolve() / "py_mt_slices"
            if slice_dir.exists():
                shutil.rmtree(slice_dir)
            slice_dir.mkdir(parents=True, exist_ok=True)
            slices = []
            for s_arch in sorted(darwin_archs):
                s_out = slice_dir / f"_py_mt_{s_arch}.so"
                self._build_py_mt_gnu_single_arch(
                    cc_cmd, native_root, src, s_out, inc_dirs, enable_hooks, s_arch, ["-arch", s_arch]
                )
                slices.append(str(s_out))
            subprocess.run(["lipo", "-create", *slices, "-output", str(out_path)], check=True)
            return

        arch = next(iter(darwin_archs)) if len(darwin_archs) == 1 else os.environ.get(
            "OCELOT_TARGET_ARCH", platform.machine()
        ).lower()
        self._build_py_mt_gnu_single_arch(
            cc_cmd, native_root, src, out_path, inc_dirs, enable_hooks, arch, darwin_flags
        )

    def _build_libocelot_msvc(
        self,
        native_root: pathlib.Path,
        out_path: pathlib.Path,
        obj_dir: pathlib.Path,
        is_x86: bool,
        is_arm64: bool,
        is_clang_cl: bool,
    ):
        cl_cmd = self._resolve_msvc_cl_cmd("clang-cl.exe" if is_clang_cl else "cl.exe", prefer_c=False)
        common = [
            "/nologo", "/std:c++20", "/O2", "/DNDEBUG", "/MD", "/EHs-c-", "/GR-", "/W4",
            "/DOCELOT_BUILDING=1", "/DOCELOT_DLL=1", "/DOCELOT_ENABLE_TEST_HOOKS=0",
            f"/I{native_root / 'include'}",
        ]
        if is_clang_cl and is_arm64:
            common.append("-clang:-mno-outline-atomics")
        simd_table = X86_SIMD_TUS if is_x86 else (ARM64_SIMD_TUS if is_arm64 else [])
        objs = []
        dispatch_defs = []
        for rel, define, gnu_flags, msvc_flags in simd_table:
            if not is_clang_cl and ("_gfni" in rel or "ssse3" in rel):
                continue
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.obj"
                tu_flags = [f"-clang:{f}" for f in gnu_flags] if is_clang_cl else msvc_flags
                subprocess.run([*cl_cmd, *common, *tu_flags, "/c", str(src), f"/Fo{obj}"], check=True)
                objs.append(str(obj))
                dispatch_defs.append(f"/D{define}")
        if is_clang_cl and is_x86:
            base_flags = [f"-clang:{f}" for f in X86_BASELINE_FLAGS]
        elif is_clang_cl and is_arm64:
            base_flags = ["-clang:-march=armv8-a+nosimd+nocrypto", "-clang:-mgeneral-regs-only"]
        else:
            base_flags = []
        for rel in CORE_SOURCES:
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.obj"
                subprocess.run([*cl_cmd, *common, *base_flags, *dispatch_defs, "/c", str(src), f"/Fo{obj}"], check=True)
                objs.append(str(obj))
        subprocess.run([*cl_cmd, "/nologo", "/LD", *objs, "bcrypt.lib", f"/Fe{out_path}"], check=True)

    def _build_libocelot_gnu_single_arch(
        self,
        cxx_cmd: list,
        native_root: pathlib.Path,
        out_path: pathlib.Path,
        obj_dir: pathlib.Path,
        arch: str,
        arch_flags: list,
    ) -> None:
        is_x86 = arch in ("x86_64", "amd64")
        is_arm64 = arch in ("aarch64", "arm64")
        is_wasm = arch.startswith("wasm")

        common = [
            "-std=c++20", "-O3", "-DNDEBUG",
            "-Wall", "-Wextra", "-Wpedantic", "-Wvla", "-Werror", "-fstack-usage",
            "-fno-exceptions", "-fno-rtti", "-fno-lto",
            "-fvisibility=hidden", "-fvisibility-inlines-hidden",
            "-DOCELOT_BUILDING=1", "-DOCELOT_DLL=1", "-DOCELOT_ENABLE_TEST_HOOKS=0",
            f"-I{native_root / 'include'}",
            *arch_flags,
        ]
        if sys.platform != "win32":
            common.append("-fPIC")

        if is_x86:
            simd_table = X86_SIMD_TUS
            baseline_flags = X86_BASELINE_FLAGS
        elif is_arm64:
            if sys.platform == "darwin":
                common.extend(["-mcpu=generic", "-mtune=apple-m1"])
            else:
                common.append("-mno-outline-atomics")
            simd_table = ARM64_SIMD_TUS
            baseline_flags = ["-march=armv8-a+nosimd+nocrypto", "-mgeneral-regs-only"]
        elif is_wasm:
            simd_table = WASM_SIMD_TUS
            baseline_flags = ["-mno-simd128", "-mno-relaxed-simd"]
        else:
            simd_table = []
            baseline_flags = []

        objs = []
        dispatch_defs = []

        compile_jobs = []
        for rel, define, isa_flags, _msvc_flags in simd_table:
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.o"
                compile_jobs.append(([*cxx_cmd, *common, *isa_flags, "-c", str(src), "-o", str(obj)], str(obj)))
                dispatch_defs.append(f"-D{define}")

        for rel in CORE_SOURCES:
            src = native_root / rel
            if src.is_file():
                obj = obj_dir / f"{src.stem}.o"
                compile_jobs.append((
                    [*cxx_cmd, *common, *baseline_flags, *dispatch_defs, "-c", str(src), "-o", str(obj)],
                    str(obj),
                ))

        try:
            avail_cpus = len(os.sched_getaffinity(0))
        except (AttributeError, OSError):
            avail_cpus = os.cpu_count() or 1
        max_workers = min(16, max(1, avail_cpus), max(1, len(compile_jobs)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            list(pool.map(lambda j: subprocess.run(j[0], check=True), compile_jobs))
        objs = [j[1] for j in compile_jobs]

        link_cmd = [*cxx_cmd, "-shared", "-fno-lto", "-fvisibility=hidden", *arch_flags]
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

    def build_extension(self, ext):
        if ext.name == "ocelot._py_mt":
            self._build_py_mt(ext)
            return
        if ext.name != "ocelot._libocelot":
            super().build_extension(ext)
            return

        native_root = _resolve_native_root()
        darwin_flags, darwin_archs = _darwin_arch_info()
        out_path = pathlib.Path(self.get_ext_fullpath(ext.name)).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        obj_dir = pathlib.Path(self.build_temp).resolve() / "ocelot_objs"
        if obj_dir.exists():
            shutil.rmtree(obj_dir)
        obj_dir.mkdir(parents=True, exist_ok=True)

        drv = self._compiler_driver_kind()
        if drv in ("msvc", "clang-cl"):
            arch = os.environ.get("OCELOT_TARGET_ARCH", platform.machine()).lower()
            self._build_libocelot_msvc(
                native_root,
                out_path,
                obj_dir,
                arch in ("x86_64", "amd64"),
                arch in ("aarch64", "arm64"),
                drv == "clang-cl",
            )
            return

        cxx_raw = os.environ.get("CXX", "g++" if sys.platform != "darwin" else "clang++")
        cxx_cmd = shlex.split(cxx_raw) if cxx_raw.strip() else ["g++"]

        if len(darwin_archs) > 1:
            slices = []
            for s_arch in sorted(darwin_archs):
                s_obj_dir = obj_dir / s_arch
                s_obj_dir.mkdir(parents=True, exist_ok=True)
                s_out = obj_dir / f"libocelot_{s_arch}.dylib"
                self._build_libocelot_gnu_single_arch(
                    cxx_cmd, native_root, s_out, s_obj_dir, s_arch, ["-arch", s_arch]
                )
                slices.append(str(s_out))
            subprocess.run(["lipo", "-create", *slices, "-output", str(out_path)], check=True)
            return

        arch = next(iter(darwin_archs)) if len(darwin_archs) == 1 else os.environ.get(
            "OCELOT_TARGET_ARCH", platform.machine()
        ).lower()
        self._build_libocelot_gnu_single_arch(cxx_cmd, native_root, out_path, obj_dir, arch, darwin_flags)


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

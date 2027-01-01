#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/paths.py — 统一路径解析（消灭盘符硬编码）。

解析优先级（高 → 低）：
  1. 进程环境变量（WORK_ROOT / LK_FORGE_STOCK_IMG / LK_FORGE_FASTBOOT / LK_FORGE_MTKSIGN / LK_PRIVATE_DIR / LK_ASSETS_DIR）
     向后兼容旧变量名：LK_STOCK_IMG / BASE_IMAGE、LK_FASTBOOT_BIN、LK_SIGNER_DIR
  2. 仓库根目录的本地配置 `.env.local`（gitignored，KEY=VALUE 格式）
  3. 相对本仓库根目录自动回退（LK_FORGE_ROOT.parent 为 WORK_ROOT）

在 profile TOML 或脚本里可用占位符：
  ${WORK_ROOT}       四仓共同父目录（或本地资产根目录）
  ${LK_FORGE_ROOT}   lk-forge 仓库根
  ${LK_SIGNER_DIR}   mtksign 工具目录
  ${LK_PRIVATE_DIR}  本地自定义目录（gitignored，不提交）
  ${LK_ASSETS_DIR}   本地镜像资产目录（默认等于 WORK_ROOT）
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

LK_FORGE_ROOT = Path(__file__).resolve().parents[1]
_ENV_CACHE: dict[str, str] | None = None
_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _load_dotenv_local() -> dict[str, str]:
    global _ENV_CACHE
    if _ENV_CACHE is not None:
        return _ENV_CACHE
    data: dict[str, str] = {}
    env_file = LK_FORGE_ROOT / ".env.local"
    if env_file.is_file():
        for raw in env_file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                data[k] = v
    _ENV_CACHE = data
    return data


def get_var(name: str, default: str | None = None) -> str:
    v = os.environ.get(name)
    if v:
        return v
    local = _load_dotenv_local()
    if name in local and local[name]:
        return local[name]
    if default is not None:
        return default
    return ""


def get_first_var(*names: str, default: str = "") -> str:
    """Return the first non-empty env / .env.local value among `names` (process env wins per key)."""
    for name in names:
        v = os.environ.get(name)
        if v:
            return v
    local = _load_dotenv_local()
    for name in names:
        if name in local and local[name]:
            return local[name]
    return default


def get_stock_img_var() -> str:
    """Official stock image var: LK_FORGE_STOCK_IMG (backward compat: LK_STOCK_IMG, BASE_IMAGE)."""
    return get_first_var("LK_FORGE_STOCK_IMG", "LK_STOCK_IMG", "BASE_IMAGE")


def get_mtksign_var() -> str:
    """Official mtksign dir var: LK_FORGE_MTKSIGN (backward compat: LK_SIGNER_DIR)."""
    return get_first_var("LK_FORGE_MTKSIGN", "LK_SIGNER_DIR")


def _expand_basic_path(raw: str) -> Path:
    """Expand ${WORK_ROOT}/${LK_FORGE_ROOT} and Git-Bash /g/... paths without recursing into signer_dir()."""
    s = str(raw).strip()
    if "${" in s:
        basic = {
            "WORK_ROOT": work_root().as_posix(),
            "LK_FORGE_ROOT": LK_FORGE_ROOT.as_posix(),
        }
        s = _PLACEHOLDER_RE.sub(lambda m: basic.get(m.group(1), m.group(0)), s)
    if len(s) >= 3 and s[0] == "/" and s[2] == "/":
        s = s[1].upper() + ":" + s[2:]
    p = Path(s)
    if not p.is_absolute():
        p = LK_FORGE_ROOT / p
    return p.resolve()


def configured_mtksign_dir() -> Path | None:
    """Return resolved mtksign directory ONLY if explicitly configured via env or .env.local."""
    raw = get_mtksign_var()
    if not raw:
        return None
    return _expand_basic_path(raw)


def work_root() -> Path:
    return Path(get_var("WORK_ROOT", str(LK_FORGE_ROOT.parent))).resolve()


def assets_dir() -> Path:
    return Path(get_var("LK_ASSETS_DIR", str(work_root()))).resolve()


def signer_dir() -> Path:
    raw = get_mtksign_var()
    if raw:
        return _expand_basic_path(raw)
    # Keep silent local workspace fallback only if present on disk; never leak to external users.
    legacy = work_root() / "iqooz8-uefi-2026-11-02" / "tmp-assets" / "lkfb" / "mtksign"
    if legacy.is_dir():
        return legacy.resolve()
    return (LK_FORGE_ROOT / "tools" / "mtksign").resolve()


def private_dir() -> Path:
    default = work_root() / "lk-forge-local"
    return Path(get_var("LK_PRIVATE_DIR", str(default))).resolve()


def resolve_path(raw: str | Path) -> Path:
    """展开占位符与 Git-Bash 风格路径（/g/x/y -> G:/x/y）。"""
    s = str(raw).strip()
    if "${" in s:
        lazy_resolvers = {
            "WORK_ROOT": lambda: work_root().as_posix(),
            "LK_FORGE_ROOT": lambda: LK_FORGE_ROOT.as_posix(),
            "LK_SIGNER_DIR": lambda: signer_dir().as_posix(),
            "LK_FORGE_MTKSIGN": lambda: signer_dir().as_posix(),
            "LK_PRIVATE_DIR": lambda: private_dir().as_posix(),
            "LK_ASSETS_DIR": lambda: assets_dir().as_posix(),
        }

        def _sub(m: re.Match[str]) -> str:
            key = m.group(1)
            fn = lazy_resolvers.get(key)
            if fn is not None:
                return fn()
            val = get_var(key)
            return val if val else m.group(0)

        s = _PLACEHOLDER_RE.sub(_sub, s)
    if len(s) >= 3 and s[0] == "/" and s[2] == "/":
        s = s[1].upper() + ":" + s[2:]
    p = Path(s)
    if not p.is_absolute():
        cand = LK_FORGE_ROOT / p
        if cand.exists():
            return cand
    return p


def default_fastboot() -> Path:
    exe = "fastboot.exe" if os.name == "nt" else "fastboot"
    return work_root() / "iqooz8-uefi-2026-11-02" / "tools" / "vendor" / "platform-tools" / exe


def resolve_fastboot(explicit: str | Path | None = None) -> tuple[Path | None, str]:
    """Resolve the host `fastboot` binary fail-closed (never returns a bare missing name).

    Search order:
      1. Explicit `--fastboot <path>` argument (if given and missing, fails immediately).
      2. `LK_FORGE_FASTBOOT` (or legacy `LK_FASTBOOT_BIN`) env var / `.env.local`.
      3. Vendored platform-tools under WORK_ROOT (if present on disk).
      4. `fastboot` on `PATH` (`shutil.which("fastboot")`).

    Returns `(Path, "")` on success, or `(None, actionable_error)` on failure.
    """
    if explicit is not None and str(explicit).strip():
        cand = resolve_path(explicit)
        if cand.is_file():
            return cand, ""
        return None, (
            f"fastboot binary not found at explicit --fastboot path: {cand}. "
            "Pass a valid path to --fastboot, set LK_FORGE_FASTBOOT, or add platform-tools to PATH."
        )

    checked: list[str] = []
    for var_name in ("LK_FORGE_FASTBOOT", "LK_FASTBOOT_BIN"):
        env_fb = get_var(var_name, "")
        if env_fb:
            p_env = resolve_path(env_fb)
            if p_env.is_file():
                return p_env, ""
            checked.append(f"{var_name}={p_env}")

    vendored = default_fastboot()
    if vendored.is_file():
        return vendored, ""

    on_path = shutil.which("fastboot") or shutil.which("fastboot.exe")
    if on_path:
        p_path = Path(on_path)
        if p_path.is_file():
            return p_path, ""
    checked.append("PATH=fastboot")

    return None, (
        "fastboot binary not found (checked: "
        + ", ".join(checked)
        + "). Pass --fastboot <path>, set LK_FORGE_FASTBOOT (env or .env.local), "
        "or add Android platform-tools to PATH."
    )


def find_llvm_tool(name: str) -> tuple[str | None, list[str]]:
    """Unified LLVM toolchain probe shared by slot_c/build_slot_c.py and port_wizard doctor.

    Searches PATH, LLVM_DIR / CLANG_DIR, MSYS2_ROOT, standard MSYS2 roots (bin, usr/bin,
    clang64/bin, ucrt64/bin, mingw64/bin), and C:\\Program Files\\LLVM\\bin.
    """
    names = [name]
    if name == "lld":
        names.append("ld.lld")
    elif name == "ld.lld":
        names.append("lld")

    for nm in names:
        found = shutil.which(nm)
        if found:
            return found, ["PATH"]

    checked: list[str] = ["PATH"]
    exes = [f"{nm}.exe" if os.name == "nt" else nm for nm in names]

    for env_var in ("LLVM_DIR", "CLANG_DIR"):
        v = get_var(env_var, "").strip()
        if v:
            for exe in exes:
                for cand in (Path(v) / exe, Path(v) / "bin" / exe):
                    checked.append(str(cand))
                    if cand.is_file():
                        return str(cand), checked

    sys_drive = os.environ.get("SystemDrive", "C:") + os.sep
    roots = [
        get_var("MSYS2_ROOT", "").strip(),
        os.path.join(sys_drive, "msys64"),
        os.path.join(sys_drive, "Program Files", "LLVM"),
    ]
    for r in roots:
        if not r:
            continue
        for sub in ("bin", "usr/bin", "clang64/bin", "ucrt64/bin", "mingw64/bin"):
            for exe in exes:
                cand = Path(r) / sub / exe
                checked.append(str(cand))
                if cand.is_file():
                    return str(cand), checked

    return None, checked


def env_with_fastboot(fb: Path | None) -> dict[str, str]:
    """Return subprocess env with `fb.parent` prepended to PATH so helper scripts find fastboot."""
    env = os.environ.copy()
    if fb is not None:
        fb_dir = str(fb.parent)
        cur_path = env.get("PATH", "")
        parts = cur_path.split(os.pathsep) if cur_path else []
        if fb_dir not in parts:
            env["PATH"] = fb_dir + (os.pathsep + cur_path if cur_path else "")
        env["LK_FORGE_FASTBOOT"] = str(fb)
    return env


# ---------------------------------------------------------------------------
# Host-visible staging paths (WSL driving a Windows fastboot.exe)
# ---------------------------------------------------------------------------
_WSL_DRVFS_RE = re.compile(r"^/mnt/([A-Za-z])/(.*)$")


def is_windows_exe(path: Path) -> bool:
    """True when `path` names a Windows executable (fastboot.exe etc.)."""
    return path.name.lower().endswith(".exe")


def host_path_for_exe(path: Path) -> str:
    """Render `path` the way a Windows client binary can open it.

    WSL only exposes `/mnt/<drive>/...` to Windows binaries, passed as
    `<DRIVE>:\\rest`.  Every other path is returned unchanged (native hosts, or
    WSL binaries that understand POSIX paths).
    """
    m = _WSL_DRVFS_RE.match(str(path))
    if m:
        return f"{m.group(1).upper()}:\\" + m.group(2).replace("/", "\\")
    return str(path)


def fastboot_exe_needs_host_path(fb: Path) -> bool:
    """True when the fastboot binary is a Windows exe driven from a POSIX host."""
    if not is_windows_exe(fb):
        return False
    return os.name != "nt"


def stage_dir_for(fb: Path, explicit: str | Path | None = None) -> tuple[Path | None, str]:
    """Pick the directory a `fastboot stage` payload may be written to.

    `fastboot stage <file>` makes the *fastboot binary itself* open the file, so
    when that binary is a Windows exe on WSL the payload must live under a
    drvfs mount.  Order: `--stage-dir` -> `LK_FORGE_STAGE_DIR` -> temp dir (only
    accepted when the fastboot binary can see it).  Fail-closed with an
    actionable message instead of a bare "cannot load" from fastboot.
    """
    import tempfile

    raw = explicit if explicit is not None else os.environ.get("LK_FORGE_STAGE_DIR", "")
    if raw:
        cand = resolve_path(raw)
    elif fastboot_exe_needs_host_path(fb):
        # /mnt/<drive> is the only thing a Windows binary can open: try the
        # platform temp dir first, then the repo's drvfs siblings are NOT
        # guessed -- the caller must opt in.
        cand = Path(tempfile.gettempdir())
    else:
        cand = Path(tempfile.gettempdir())

    if fastboot_exe_needs_host_path(fb) and not _WSL_DRVFS_RE.match(str(cand)):
        return None, (
            f"fastboot is a Windows binary ({fb}) but the staging directory "
            f"{cand} is not visible to Windows. Pass --stage-dir <dir under "
            "/mnt/<drive>/...> or set LK_FORGE_STAGE_DIR."
        )
    try:
        cand.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return None, f"cannot create staging directory {cand}: {exc}"
    if not os.access(cand, os.W_OK):
        return None, f"staging directory {cand} is not writable"
    return cand, ""

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/port_wizard.py -- Unified multi-device LK-Forge porting & build-verify CLI.

Subcommands:
  doctor       Check host dependencies (Python, keystone, unicorn, pillow, fastboot,
               clang/lld, .env.local, mtksign, .fastboot-policy.toml) with concrete fixes.
  list         List registered three-tier & flat profiles; optional --stock sha256 match.
  init         Validate a stock MTK LK image, scan inferred all-zero caves (>= 256 B),
               and scaffold clean profiles/devices/<vendor>/<device>/device.toml + fw/<ver>.toml
               with zero device remnants (all symbols UNKNOWN, all caves exec_verified=false).
  scan         Strictly read-only L1 API + hook candidate probe (UNIQUE vs AMBIGUOUS/MISSING).
               Never modifies any profile file.
  build-verify Fail-closed profile validation -> placement check -> build mirror image +
               SLTX slot modules (Ambient + AMBA v2 + Classic fbui_pro) into
               out/<vendor>/<device>/<fw>/ -> offline gates -> print SHA-256 & safe flash
               commands with [slot_policy] redlines (PRINT ONLY, never flashes).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.lkprofile import (
    DEFAULT_ALIAS_BASE,
    MtkImageError,
    MtkLkImage,
    render_claims_json,
    render_device_toml,
    render_fw_toml,
    scan_candidates,
    validate_profile,
    validate_slug,
)
from core.paths import (
    configured_mtksign_dir,
    find_llvm_tool,
    get_stock_img_var,
    get_var,
    resolve_fastboot,
    resolve_path,
    signer_dir,
    work_root,
)
from core.profile_loader import (
    PROFILES_DIR,
    ProfileError,
    default_artifact_dir,
    discover_profiles,
    find_profile_by_sha256,
    load_profile_with_meta,
    resolve_profile_spec,
    sha256_file,
)
from core.slot_policy import DEFAULT_FALLBACK_SLOT, DEFAULT_WORK_SLOT, SlotPolicyError, validate_pair
from core.slot_ui import (
    SlotUiError,
    build_artifacts as build_slot_ui_artifacts,
    requires_fbui_symbols,
    resolve_slot_ui_backend,
)
from core.slotfmt import SLTX_DEFAULT_OFF
from scripts.check_placement import check_profile_placement, check_superset
from scripts.scan_holes import scan_zero_holes


def _harden_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _out(line: str = "") -> None:
    print(str(line), flush=True)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rel_display(p: Path) -> str:
    try:
        return p.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return str(p)


def _find_fastboot() -> str | None:
    fb, _err = resolve_fastboot()
    return str(fb) if fb is not None else None


def _find_local_stock_for_sha(want_sha: str | None) -> Path | None:
    """Resolve local stock image from env / .env.local ONLY if sha256 matches (when known)."""
    for key in ("LK_FORGE_STOCK_IMG", "LK_STOCK_IMG", "BASE_IMAGE"):
        raw = get_var(key)
        if not raw:
            continue
        cand = resolve_path(raw)
        if not cand.is_file():
            continue
        if want_sha and len(want_sha) == 64:
            if sha256_file(cand).lower() == want_sha.lower():
                return cand.resolve()
        else:
            return cand.resolve()
    return None


# ------------------------------------------------------------------ Subcommand: doctor
def cmd_doctor(args: argparse.Namespace) -> int:
    checks: list[dict[str, Any]] = []

    def add(
        name: str,
        required: bool,
        ok: bool,
        detail: str,
        fix: str = "",
    ) -> None:
        checks.append(
            {
                "name": name,
                "required": required,
                "ok": ok,
                "detail": detail,
                "fix": fix,
            }
        )

    # 1. Python >= 3.11
    py_ok = sys.version_info >= (3, 11)
    add(
        "python>=3.11",
        True,
        py_ok,
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} ({sys.executable})",
        "Install Python 3.11+ from https://www.python.org/downloads/",
    )

    # 2. Required Python packages
    py_mods = [
        ("tomllib", "tomllib", True, "Upgrade to Python 3.11+ (tomllib is in stdlib)"),
        ("keystone", "keystone-engine", True, "pip install keystone-engine"),
        ("unicorn", "unicorn", True, "pip install unicorn"),
        ("PIL", "pillow", True, "pip install pillow"),
    ]
    for mod_name, pkg_name, req, fix_cmd in py_mods:
        spec = importlib.util.find_spec(mod_name)
        ok = spec is not None
        ver = ""
        if ok:
            try:
                m = __import__(mod_name)
                ver = getattr(m, "__version__", "") or ""
            except Exception as exc:
                ok = False
                ver = f"import error: {exc}"
        detail = f"{pkg_name}" + (f" ({ver})" if ver else " (installed)") if ok else f"{pkg_name} not importable"
        add(f"py:{mod_name}", req, ok, detail, fix_cmd)

    # 3. fastboot (optional for offline work, required for device operations)
    fb = _find_fastboot()
    add(
        "fastboot",
        False,
        fb is not None,
        fb if fb else "not found on PATH or LK_FORGE_FASTBOOT",
        "Install Android Platform Tools and add fastboot to PATH (or set LK_FORGE_FASTBOOT in .env.local)",
    )

    # 4. clang / lld (optional, for slot_c C modules; shared probe with slot_c/build_slot_c.py)
    clang_p, _ = find_llvm_tool("clang")
    add(
        "clang (slot_c)",
        False,
        clang_p is not None,
        clang_p if clang_p else "not found (optional: only needed for slot_c C modules)",
        "Install LLVM/Clang or MSYS2 (winget install LLVM.LLVM / apt install clang lld; or set LLVM_DIR / MSYS2_ROOT)",
    )

    lld_p, _ = find_llvm_tool("lld")
    add(
        "lld (slot_c)",
        False,
        lld_p is not None,
        lld_p if lld_p else "not found (optional: only needed for slot_c C modules)",
        "Install lld alongside LLVM/Clang (winget install LLVM.LLVM / apt install lld; or set LLVM_DIR / MSYS2_ROOT)",
    )

    # 5. .env.local
    env_file = ROOT / ".env.local"
    env_ok = env_file.is_file()
    stock_raw = get_stock_img_var()
    env_detail = (
        f"{_rel_display(env_file)} (LK_FORGE_STOCK_IMG={'set' if stock_raw else 'unset'})"
        if env_ok
        else "missing (optional for CI; recommended locally for stock image / fastboot paths)"
    )
    add(
        ".env.local",
        False,
        env_ok,
        env_detail,
        "Create .env.local at repo root with LK_FORGE_STOCK_IMG=/abs/path/to/stock-lk.img and LK_FORGE_FASTBOOT=/abs/path/to/fastboot",
    )

    # 6. mtksign signer dir (optional; offline build/verify does NOT require mtksign)
    cfg_sdir = configured_mtksign_dir()
    sdir = cfg_sdir if cfg_sdir is not None else signer_dir()
    s_ok = sdir.is_dir() and (sdir / "verify_mtk_image.py").is_file()
    if s_ok:
        s_detail = str(sdir)
    elif cfg_sdir is not None:
        s_detail = f"not found at configured LK_FORGE_MTKSIGN={cfg_sdir} (optional; offline build/verify does not require mtksign)"
    else:
        s_detail = "not configured (optional; offline build/verify does not require mtksign; only needed for CERT2/G5 re-signing)"
    add(
        "mtksign (G5)",
        False,
        s_ok,
        s_detail,
        "Optional: set LK_FORGE_MTKSIGN in .env.local if you have a local mtksign directory (not needed for offline build/verify)",
    )

    # 7. .fastboot-policy.toml (optional host fastboot guard config)
    fb_pol_candidates = [ROOT / ".fastboot-policy.toml", work_root() / ".fastboot-policy.toml"]
    fb_pol = next((p for p in fb_pol_candidates if p.is_file()), None)
    add(
        ".fastboot-policy.toml",
        False,
        fb_pol is not None,
        str(fb_pol) if fb_pol else "not configured (profile [slot_policy] + write_guard still active)",
        "Optional: create .fastboot-policy.toml to pin host fastboot serial/partition policy",
    )

    req_fail = [c for c in checks if c["required"] and not c["ok"]]
    opt_miss = [c for c in checks if (not c["required"]) and not c["ok"]]

    if args.json:
        _out(
            json.dumps(
                {
                    "ok": len(req_fail) == 0,
                    "required_failures": len(req_fail),
                    "optional_missing": len(opt_miss),
                    "checks": checks,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if not req_fail else 1

    _out(f"== port_wizard doctor (root: {ROOT})")
    for c in checks:
        if c["ok"]:
            tag = "[PASS]"
        elif c["required"]:
            tag = "[FAIL]"
        else:
            tag = "[OPT ]"
        _out(f"  {tag} {c['name']:<22s} {c['detail']}")
        if (not c["ok"]) and c["fix"]:
            _out(f"         fix: {c['fix']}")

    _out("")
    status = "PASS" if not req_fail else "FAIL"
    _out(
        f"DOCTOR: {status} "
        f"(required_fail={len(req_fail)}, optional_missing={len(opt_miss)})"
    )
    return 0 if not req_fail else 1


# ------------------------------------------------------------------ Subcommand: list
def cmd_list(args: argparse.Namespace) -> int:
    pdir = Path(args.profiles_dir).resolve() if args.profiles_dir else PROFILES_DIR
    entries = discover_profiles(pdir, include_flat=not args.tiered_only)

    stock_sha: str | None = None
    matched_paths: set[Path] = set()
    if args.stock:
        sp = resolve_path(args.stock)
        if not sp.is_file():
            _out(f"ERROR: stock image not found: {args.stock}")
            return 2
        stock_sha = sha256_file(sp)
        hits = find_profile_by_sha256(
            stock_sha,
            profiles_dir=pdir,
            include_flat=not args.tiered_only,
            prefer_tiered=False,
        )
        matched_paths = {h.path for h in hits}

    if args.json:
        payload = {
            "profiles_dir": str(pdir),
            "stock_sha256": stock_sha,
            "profiles": [
                {
                    "id": e.full_id,
                    "layout": e.layout,
                    "vendor": e.vendor,
                    "device": e.device,
                    "fw": e.fw,
                    "soc": e.soc,
                    "model": e.model,
                    "work_slot": e.work_slot,
                    "fallback_slot": e.fallback_slot,
                    "sha256": e.sha256,
                    "path": _rel_display(e.path),
                    "extends_chain": [p.name for p in e.chain],
                    "matches_stock": e.path in matched_paths,
                }
                for e in entries
            ],
        }
        _out(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    _out(f"== port_wizard list (profiles: {_rel_display(pdir)})")
    if stock_sha:
        _out(f"   stock sha256: {stock_sha}")
    if not entries:
        _out("   (no profiles found)")
        return 0

    _out("")
    _out(f"{'M':<2} {'ID':<28} {'LAYOUT':<7} {'SOC':<10} {'SLOTS':<11} {'SHA256[:12]':<13} {'PATH'}")
    _out("-" * 100)
    for e in entries:
        mark = "*" if e.path in matched_paths else " "
        slots = f"{e.work_slot}/{e.fallback_slot}"
        sha_short = e.sha256[:12] if e.sha256 else "UNKNOWN"
        soc_s = e.soc or "-"
        _out(
            f"{mark:<2} {e.full_id:<28} {e.layout:<7} {soc_s:<10} "
            f"{slots:<11} {sha_short:<13} {_rel_display(e.path)}"
        )

    tiered_cnt = sum(1 for e in entries if e.layout == "tiered")
    flat_cnt = sum(1 for e in entries if e.layout == "flat")
    _out("")
    _out(f"TOTAL: {len(entries)} profile(s) ({tiered_cnt} tiered, {flat_cnt} flat)")
    if stock_sha:
        if matched_paths:
            names = ", ".join(e.full_id for e in entries if e.path in matched_paths)
            _out(f"STOCK MATCH: {len(matched_paths)} hit(s) -> {names}")
        else:
            _out("STOCK MATCH: 0 hits (run `python scripts/port_wizard.py init --stock <lk.img> --vendor <v> --device <d> --fw <ver>`)")
    return 0


# ------------------------------------------------------------------ Subcommand: init
def cmd_init(args: argparse.Namespace) -> int:
    try:
        vendor = validate_slug(args.vendor, "vendor")
        device = validate_slug(args.device, "device")
        fw = validate_slug(args.fw, "fw")
        work_slot, fallback_slot = validate_pair(args.work_slot, args.fallback_slot)
    except (ValueError, SlotPolicyError) as exc:
        _out(f"ERROR: {exc}")
        return 2

    stock_path = resolve_path(args.stock)
    if not stock_path.is_file():
        _out(f"ERROR: stock image not found: {args.stock}")
        return 2

    try:
        img = MtkLkImage(stock_path)
    except (MtkImageError, OSError) as exc:
        _out(f"ERROR: invalid MTK LK stock image: {exc}")
        return 2

    pdir = Path(args.profiles_dir).resolve() if args.profiles_dir else PROFILES_DIR
    dev_dir = pdir / "devices" / vendor / device
    fw_dir = dev_dir / "fw"
    dev_toml = dev_dir / "device.toml"
    fw_toml = fw_dir / f"{fw}.toml"

    if fw_toml.exists() and not args.force:
        _out(f"ERROR: firmware profile already exists: {fw_toml} (pass --force to overwrite)")
        return 2

    is_armv7 = img.arch == "armv7"

    # Optional SoC profile linking (skip ARM64 SoC template on ARMv7 32-bit LK)
    soc_extends: str | None = None
    has_soc = False
    if args.soc:
        try:
            soc_slug = validate_slug(args.soc, "soc")
        except ValueError as exc:
            _out(f"ERROR: {exc}")
            return 2
        if not is_armv7:
            soc_cand = pdir / "soc" / f"{soc_slug}.toml"
            if soc_cand.is_file():
                soc_extends = f"../../../soc/{soc_slug}.toml"
                has_soc = True

    # Scan static all-zero holes >= min_hole (strictly INFERRED, exec_verified = false).
    # Skip AArch64 PC-relative instruction filtering on ARMv7 32-bit LK.
    holes = scan_zero_holes(img, min_len=args.min_hole, check_pc_refs=(not is_armv7))
    cave_dicts: list[dict[str, Any]] = []
    for h in holes:
        if h["status"] != "INFERRED":
            continue
        entry = dict(h)
        entry["name"] = f"inferred_0x{h['bin']:x}"
        cave_dicts.append(entry)
    cave_dicts.sort(key=lambda c: (-int(c.get("usable_bytes", 0)), int(c.get("bin", 0))))

    fw_dir.mkdir(parents=True, exist_ok=True)
    created_dev = False
    if (not dev_toml.exists()) or args.force:
        dev_text = render_device_toml(
            vendor=vendor,
            device=device,
            model=args.model,
            soc=args.soc,
            soc_extends=soc_extends,
            work_slot=work_slot,
            fallback_slot=fallback_slot,
            arch=img.arch,
        )
        dev_toml.write_text(dev_text, encoding="utf-8")
        created_dev = True

    claims_name = f"{fw}.claims.json"
    claims_json = fw_dir / claims_name
    created_claims = False
    if (not claims_json.exists()) or args.force:
        claims_text = render_claims_json(
            vendor=vendor,
            device=device,
            fw=fw,
            sha256=img.sha256,
            payload_bin=img.payload_off,
            payload_size=img.payload_size,
            caves=cave_dicts,
            arch=img.arch,
        )
        claims_json.write_text(claims_text, encoding="utf-8")
        created_claims = True

    fw_text = render_fw_toml(
        vendor=vendor,
        device=device,
        fw=fw,
        sha256=img.sha256,
        payload_bin=img.payload_off,
        payload_size=img.payload_size,
        caves=cave_dicts,
        has_soc_extends=has_soc,
        arch=img.arch,
        claims_filename=claims_name,
    )
    fw_toml.write_text(fw_text, encoding="utf-8")

    # Sanity-check that the scaffold loads cleanly via three-tier loader
    _merged, chain = load_profile_with_meta(fw_toml)

    cave_note = (
        f"{len(cave_dicts)} inferred all-zero candidate(s) >= {args.min_hole} B "
        "(all exec_verified=false"
        + ("; fw TOML keeps top 8 by usable_bytes desc)" if len(cave_dicts) > 8 else "; sorted by usable_bytes desc)")
    )

    _out(f"== port_wizard init: {vendor}/{device}/{fw}")
    _out(f"   stock   : {stock_path}")
    _out(f"   arch    : {img.arch_detail}")
    _out(f"   sha256  : {img.sha256}")
    _out(f"   payload : file@0x{img.payload_off:X} size=0x{img.payload_size:X} ({img.payload_size} B)")
    _out(f"   parts   : " + ", ".join(f"{pt.name}(0x{pt.dsize:X})" for pt in img.parts))
    _out(f"   slots   : work={work_slot}, fallback={fallback_slot}")
    _out(f"   caves   : {cave_note}")
    _out(f"   extends : " + " -> ".join(p.name for p in chain))
    _out(f"   device  : {_rel_display(dev_toml)} ({'written' if created_dev else 'kept existing'})")
    _out(f"   fw      : {_rel_display(fw_toml)} (written)")
    _out(f"   claims  : {_rel_display(claims_json)} ({'written' if created_claims else 'kept existing'})")
    _out("")
    if is_armv7:
        _out("[ARCH NOTICE] Detected 32-bit ARMv7 LK (AArch32), NOT ARM64 LK2.")
        _out("  - One-click mirror auto-porting (port_wizard scan / orchestrate / build-verify)")
        _out("    currently targets ARM64 LK2 only; AArch64 PC-ref filtering was skipped.")
        _out("  - For ARMv7 devices, use the cross-arch freestanding C slot path (slot_c/):")
        _out("      docs/SLOT-C-GUIDE_zh-CN.md")
        _out("      python slot_c/build_slot_c.py --arch armv7")
        return 0

    _out("-- Next Steps --")
    _out("  1. Run read-only candidate probe:")
    _out(f'       python scripts/port_wizard.py scan --stock "{stock_path}" --profile "{_rel_display(fw_toml)}"')
    _out(f"  2. Verify every required [[sym]] in IDA/Ghidra and fill `addr` in {_rel_display(fw_toml)}.")
    _out("  3. Verify target cave executability (RX page table / runtime) and set `exec_verified = true` + `provenance`.")
    _out("  4. Port hook [[patch]] entries (with exact stock `expect_bytes`; see commented template in fw TOML) and run:")
    _out(f'       python scripts/port_wizard.py build-verify --device {vendor}/{device} --fw {fw} --stock "{stock_path}"')
    _out(f"     (Per-firmware claims scaffolded at {_rel_display(claims_json)} and auto-discovered by build-verify/orchestrate.)")
    return 0


# ------------------------------------------------------------------ Subcommand: scan
def cmd_scan(args: argparse.Namespace) -> int:
    stock_path = resolve_path(args.stock)
    if not stock_path.is_file():
        _out(f"ERROR: stock image not found: {args.stock}")
        return 2

    try:
        img = MtkLkImage(stock_path)
    except (MtkImageError, OSError) as exc:
        _out(f"ERROR: {exc}")
        return 2

    alias_base = int(args.alias_base, 0) if args.alias_base else DEFAULT_ALIAS_BASE
    prof_syms: dict[str, int | None] = {}
    prof_label: str | None = None

    if args.profile or args.device:
        try:
            p_path, prof, _entry = resolve_profile_spec(
                profile=args.profile,
                device=args.device,
                fw=args.fw,
            )
            prof_label = _rel_display(p_path)
            if not args.alias_base and isinstance(prof.get("image"), dict) and "alias_base" in prof["image"]:
                alias_base = int(prof["image"]["alias_base"])
            for s in prof.get("sym") or []:
                if isinstance(s, dict) and "name" in s:
                    addr = s.get("addr")
                    prof_syms[str(s["name"])] = addr if isinstance(addr, int) and not isinstance(addr, bool) else None
        except ProfileError as exc:
            _out(f"ERROR: {exc}")
            return 2

    if img.arch == "armv7":
        reason = (
            f"Detected {img.arch_detail}. One-click mirror candidate scanning uses AArch64 (ARM64 LK2) "
            "instruction signatures and does not apply to 32-bit ARMv7 LK. "
            "For ARMv7 devices, follow docs/SLOT-C-GUIDE_zh-CN.md (`python slot_c/build_slot_c.py --arch armv7`)."
        )
        if args.json:
            payload = {
                "stock": str(stock_path),
                "sha256": img.sha256,
                "arch": img.arch,
                "arch_detail": img.arch_detail,
                "supported": False,
                "reason": reason,
                "payload_off": img.payload_off,
                "payload_size": img.payload_size,
                "alias_base": alias_base,
                "profile": prof_label,
                "read_only": True,
                "symbols": [],
                "hooks": [],
            }
            _out(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0
        _out(f"== port_wizard scan (read-only): {stock_path}")
        _out(f"   arch    : {img.arch_detail}")
        _out(f"   sha256  : {img.sha256}")
        _out(f"   payload : file@0x{img.payload_off:X} size=0x{img.payload_size:X} ({img.payload_size} B)")
        _out("")
        _out("[UNSUPPORTED ARCH] ARMv7 32-bit LK detected — skipped AArch64 signature scan (avoiding false 25/25 MISSING).")
        _out("  - One-click mirror porting (scan / orchestrate / build-verify) currently targets ARM64 LK2.")
        _out("  - For ARMv7 targets, see docs/SLOT-C-GUIDE_zh-CN.md and run:")
        _out("      python slot_c/build_slot_c.py --arch armv7")
        _out("  - To inspect raw all-zero caves without AArch64 PC-ref filtering:")
        _out(f'      python scripts/scan_holes.py --stock "{stock_path}"')
        return 0

    sym_hits, hook_hits = scan_candidates(img, alias_base=alias_base)

    def _compare_with_profile(name: str, cands: list[int]) -> str:
        if not prof_syms:
            return ""
        if name not in prof_syms:
            return ""
        declared = prof_syms[name]
        if declared is None:
            return "[profile:UNKNOWN]"
        if len(cands) == 1 and cands[0] == declared:
            return "[profile:MATCH]"
        if declared in cands:
            return f"[profile:0x{declared:X} in cands]"
        return f"[profile:DIFF 0x{declared:X}]"

    if args.json:
        payload = {
            "stock": str(stock_path),
            "sha256": img.sha256,
            "arch": img.arch,
            "arch_detail": img.arch_detail,
            "supported": True,
            "payload_off": img.payload_off,
            "payload_size": img.payload_size,
            "alias_base": alias_base,
            "profile": prof_label,
            "read_only": True,
            "symbols": [
                {
                    "name": h.name,
                    "kind": h.kind,
                    "status": h.status,
                    "hits": h.hits,
                    "candidates": [f"0x{x:X}" for x in h.candidates],
                    "sig": h.sig,
                    "profile_cmp": _compare_with_profile(h.name, h.candidates),
                }
                for h in sym_hits
            ],
            "hooks": [
                {
                    "name": h.name,
                    "kind": h.kind,
                    "status": h.status,
                    "hits": h.hits,
                    "candidates": [f"0x{x:X}" for x in h.candidates],
                    "sig": h.sig,
                }
                for h in hook_hits
            ],
        }
        _out(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    _out(f"== port_wizard scan (read-only): {stock_path}")
    _out(f"   arch    : {img.arch_detail}")
    _out(f"   sha256  : {img.sha256}")
    _out(f"   payload : file@0x{img.payload_off:X} size=0x{img.payload_size:X} ({img.payload_size} B)")
    if prof_label:
        _out(f"   profile : {prof_label} (comparison only; NEVER modified)")
    _out("")
    _out("-- L1 API & core symbol candidates (UNIQUE vs AMBIGUOUS/MISSING; verify in IDA/Ghidra) --")
    for h in sym_hits:
        cstr = " ".join(f"0x{x:X}" for x in h.candidates[:6]) or "-"
        if len(h.candidates) > 6:
            cstr += f" (+{len(h.candidates) - 6})"
        cmp_s = _compare_with_profile(h.name, h.candidates)
        cmp_col = f" {cmp_s}" if cmp_s else ""
        _out(f"  [{h.status:<9s}] {h.name:<18s} {h.kind:<7s} hits={h.hits:<2d} {cstr:<24s}{cmp_col}  {h.sig}")

    _out("")
    _out("-- Hook string-xref candidates --")
    for h in hook_hits:
        cstr = " ".join(f"0x{x:X}" for x in h.candidates[:6]) or "-"
        if len(h.candidates) > 6:
            cstr += f" (+{len(h.candidates) - 6})"
        _out(f"  [{h.status:<9s}] {h.name:<22s} hits={h.hits:<2d} {cstr:<24s} {h.sig}")

    u_sym = sum(1 for h in sym_hits if h.status == "UNIQUE")
    a_sym = sum(1 for h in sym_hits if h.status == "AMBIGUOUS")
    m_sym = sum(1 for h in sym_hits if h.status == "MISSING")
    _out("")
    _out(
        f"SCAN SUMMARY (read-only): symbols UNIQUE={u_sym}, AMBIGUOUS={a_sym}, MISSING={m_sym} "
        f"(hooks scanned={len(hook_hits)}). Profile files were NOT modified."
    )
    return 0


# ------------------------------------------------------------------ Subcommand: build-verify
def _run_subprocess(cmd: list[str], label: str) -> tuple[bool, int, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    combined = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
    return p.returncode == 0, p.returncode, combined


def cmd_build_verify(args: argparse.Namespace) -> int:
    # 1. Resolve profile
    try:
        prof_path, prof, entry = resolve_profile_spec(
            profile=args.profile,
            device=args.device,
            fw=args.fw,
            stock_path=args.stock,
        )
    except ProfileError as exc:
        _out(f"ERROR: {exc}")
        return 2

    # Resolve [slot_policy] and [features].write_guard
    sp_sec = prof.get("slot_policy") or {}
    try:
        work_slot, fallback_slot = validate_pair(
            str(sp_sec.get("work", DEFAULT_WORK_SLOT)),
            str(sp_sec.get("fallback", DEFAULT_FALLBACK_SLOT)),
        )
    except SlotPolicyError as exc:
        _out(f"ERROR: invalid [slot_policy]: {exc}")
        return 1

    feats = prof.get("features") or {}
    wg_on = False if args.no_write_guard else bool(feats.get("write_guard", True))

    out_dir = (
        Path(args.out_dir).resolve()
        if args.out_dir
        else default_artifact_dir(prof_path, prof)
    )

    # Slot-UI backend declared by [slot_ui] (default: fbui_pro = Z8-style).
    try:
        slot_ui_backend = resolve_slot_ui_backend(prof)
    except SlotUiError as exc:
        _out(f"ERROR: invalid [slot_ui]: {exc}")
        return 1

    _out("=" * 72)
    _out(f"port_wizard build-verify: {entry.full_id}")
    _out(f"  profile  : {_rel_display(prof_path)}")
    _out(f"  extends  : " + " -> ".join(p.name for p in entry.chain))
    _out(f"  slots    : work={work_slot}, fallback={fallback_slot}  write_guard={'ON' if wg_on else 'OFF'}")
    _out(f"  slot_ui  : {slot_ui_backend}")
    _out(f"  out_dir  : {_rel_display(out_dir)}")
    _out("=" * 72)

    # 2. Fail-closed profile validation
    _out("\n[1/5] Profile completeness & fail-closed validation")
    vrep = validate_profile(
        prof,
        require_patches=True,
        strict_cave=args.strict_cave,
        require_fbui_syms=(
            not args.skip_slots and requires_fbui_symbols(slot_ui_backend)
        ),
    )
    for w in vrep.warnings:
        _out(f"  [WARN] {w}")
    for e in vrep.errors:
        _out(f"  [FAIL] {e}")
    if not vrep.ok:
        _out(
            f"REFUSE: profile validation failed ({len(vrep.errors)} error(s)). "
            "Fill all required symbols and verify target caves before building."
        )
        return 1
    _out("  [PASS] All required build symbols, [slot_policy], [image], and targeted caves validated.")

    # 3. Resolve stock image & run placement conflict / stock-expect check
    _out("\n[2/5] Stock image & patch placement conflict check")
    stock_path: Path | None = None
    if args.stock:
        cand = resolve_path(args.stock)
        if not cand.is_file():
            _out(f"  [FAIL] --stock file not found: {args.stock}")
            return 2
        stock_path = cand.resolve()
    else:
        img_sec = prof.get("image") or {}
        if isinstance(img_sec, dict) and img_sec.get("path"):
            cand = resolve_path(str(img_sec["path"]))
            if cand.is_file():
                stock_path = cand.resolve()
        if stock_path is None:
            stock_path = _find_local_stock_for_sha(entry.sha256)

    if stock_path is None:
        _out(
            "  [FAIL] No stock LK image found. Pass --stock <path/to/stock-lk.img> "
            "or configure LK_FORGE_STOCK_IMG in .env.local."
        )
        return 2

    try:
        stock_img = MtkLkImage(stock_path)
    except (MtkImageError, OSError) as exc:
        _out(f"  [FAIL] Invalid stock MTK LK image: {exc}")
        return 2

    _out(f"  [INFO] Detected stock arch: {stock_img.arch_detail}")
    if stock_img.arch == "armv7":
        _out(
            "  [FAIL] Stock image is 32-bit ARMv7 LK. One-click mirror build-verify currently "
            "targets ARM64 LK2 only. See docs/SLOT-C-GUIDE_zh-CN.md (`slot_c/build_slot_c.py --arch armv7`)."
        )
        return 1

    prep = check_profile_placement(prof, img=stock_img, enable_write_guard=wg_on)
    for w in prep.warnings:
        _out(f"  [WARN] {w}")
    for e in prep.errors:
        _out(f"  [FAIL] {e}")
    if not prep.ok:
        _out(f"REFUSE: placement check failed ({len(prep.errors)} error(s)).")
        return 1
    total_patch_bytes = sum(s.length for s in prep.spans)
    _out(
        f"  [PASS] Stock sha256 verified ({stock_img.sha256[:16]}...); "
        f"{len(prep.spans)} patch(es) ({total_patch_bytes} B) conflict-free."
    )

    # 4. Build mirror image via build/orchestrate.py
    _out("\n[3/5] Build mirror image (build/orchestrate.py)")
    out_dir.mkdir(parents=True, exist_ok=True)
    mirror_out = out_dir / "lk-forged.img"
    claims_path: Path | None = None
    if getattr(args, "claims", None):
        claims_path = resolve_path(args.claims)
    else:
        fw_sec = prof.get("firmware") if isinstance(prof.get("firmware"), dict) else {}
        decl_claims = fw_sec.get("claims") if isinstance(fw_sec, dict) else None
        if decl_claims:
            cand_cl = (prof_path.parent / str(decl_claims)).resolve()
            if not cand_cl.is_file():
                cand_cl = resolve_path(str(decl_claims))
            if cand_cl.is_file():
                claims_path = cand_cl
        if claims_path is None:
            sib_cl = prof_path.with_suffix(".claims.json")
            if sib_cl.is_file():
                claims_path = sib_cl

    orch_cmd = [
        sys.executable,
        str(ROOT / "build" / "orchestrate.py"),
        "--profile",
        str(prof_path),
        "--base",
        str(stock_path),
        "--out",
        str(mirror_out),
    ]
    if claims_path is not None:
        orch_cmd.extend(["--claims", str(claims_path)])
    if args.overlay:
        orch_cmd.extend(["--overlay", str(resolve_path(args.overlay))])
    if args.no_write_guard:
        orch_cmd.append("--no-write-guard")
    for sk in (args.allow_skip or []):
        orch_cmd.extend(["--allow-skip", sk])

    ok, rc, orch_out = _run_subprocess(orch_cmd, "orchestrate")
    for line in orch_out.splitlines():
        s = line.strip()
        if not s:
            continue
        if not ok or not s.startswith("patch "):
            _out("  " + line)
    if not ok or not mirror_out.is_file():
        _out(f"  [FAIL] orchestrate.py failed (exit={rc})")
        return 1

    # Run generic add-only superset verification against stock (when no dynamic overlay/wg override alters bytes)
    if not args.overlay and not args.no_write_guard:
        sup_ok, sup_fails, sup_stats = check_superset(
            stock_path.read_bytes(),
            mirror_out.read_bytes(),
            prof=prof,
        )
        if not sup_ok:
            for e in sup_fails:
                _out(f"  [FAIL] superset: {e}")
            return 1
        _out(
            "  [PASS] Mirror image built & add-only superset gate passed "
            f"(changed={sup_stats.get('changed_bytes', 0)} B)."
        )
    else:
        _out("  [PASS] Mirror image built (superset byte-match skipped for overlay/--no-write-guard).")

    # 5. Build SLTX slot modules (Ambient + AMBA v2 asset pack + Classic fbui_pro)
    # orchestrate 配了 LK_FORGE_SIGN_TOOL 时会额外产出「外部 OEM 重签」那份
    # （`<mirror>-signed.img`）：preloader 只认厂商 legacy 签的机型（如 xaga）
    # 必须刷它；G5 验的也是它。没有就不列，行为与旧版一致。
    signed_out = mirror_out.with_name(mirror_out.stem + "-signed" + mirror_out.suffix)
    flash_target = signed_out if signed_out.is_file() else mirror_out
    artifacts: list[tuple[str, Path, int, str]] = [
        ("stock_base", stock_path, stock_path.stat().st_size, stock_img.sha256),
        ("mirror_img", mirror_out, mirror_out.stat().st_size, sha256_file(mirror_out)),
    ]
    if flash_target is signed_out:
        artifacts.append(("mirror_signed", signed_out, signed_out.stat().st_size,
                          sha256_file(signed_out)))
    amba_off_display = 0x720000
    _out(f"\n[4/5] Build SLTX slot modules (backend: {slot_ui_backend})")
    if args.skip_slots:
        _out("  [SKIP] --skip-slots specified")
    else:
        try:
            for art in build_slot_ui_artifacts(
                slot_ui_backend, work_slot=work_slot, prof_path=prof_path
            ):
                art_path = out_dir / art.filename
                art_path.write_bytes(art.data)
                artifacts.append(
                    (art.role, art_path, len(art.data), _sha256_bytes(art.data))
                )
                _out(
                    f"  [PASS] {art.filename:<18s}: {len(art.data)} B ({art.note})"
                )
        except Exception as exc:
            _out(f"  [FAIL] SLTX slot module build failed: {exc}")
            return 1

    # 6. Offline gates
    _out("\n[5/5] Offline verification gates")
    if args.skip_gates:
        _out("  [SKIP] --skip-gates specified")
    else:
        gate_cmds: list[tuple[str, list[str]]] = [
            ("PUBLIC_GUARD", [sys.executable, str(ROOT / "verify" / "check_public.py")]),
            ("SLOT_POLICY_TEST", [sys.executable, str(ROOT / "scripts" / "test_slot_policy.py")]),
            ("DIFF_GATE_SELFTEST", [sys.executable, str(ROOT / "verify" / "diff_gate.py"), "--selftest"]),
        ]
        # Run full v24 Unicorn lifecycle emulation if this profile matches the Z8 v24 image
        if entry.vendor == "vivo" and entry.device == "iqoo-z8" and wg_on and not args.overlay:
            gate_cmds.append(
                ("EMU_V24", [sys.executable, str(ROOT / "verify" / "emu_v24.py"), "--img", str(mirror_out)])
            )

        for gname, gcmd in gate_cmds:
            gok, grc, gout = _run_subprocess(gcmd, gname)
            _out(f"  [{'PASS' if gok else 'FAIL'}] {gname} (exit={grc})")
            if not gok:
                for line in gout.splitlines()[-25:]:
                    _out("         " + line)
                return 1

    # 7. Artifact SHA-256 summary + safe flash/readback commands (PRINT ONLY)
    _out("\n" + "=" * 72)
    _out("ARTIFACTS (SHA-256)")
    _out("=" * 72)
    for role, apath, sz, digest in artifacts:
        _out(f"  {role:<13s} {sz:>10d} B  {digest}  {_rel_display(apath)}")

    _out("\n" + "=" * 72)
    _out("SAFE FLASH & READBACK COMMANDS (PRINT ONLY -- NEVER EXECUTED BY WIZARD)")
    _out("=" * 72)
    _out(f"  [SLOT_POLICY] work={work_slot}  |  fallback={fallback_slot} (READ-ONLY RESCUE)")
    _out("  [REDLINE 1]   NEVER flash fallback slot (" + fallback_slot + ").")
    _out("  [REDLINE 2]   NEVER touch preloader.")
    _out("  [REDLINE 3]   NEVER use fastbootd or --disable-verification.")
    _out("  [REDLINE 4]   Read back & verify SHA-256 BEFORE cold-boot reboot-bootloader.")
    _out("")
    _out("  # 1. Flash mirror image ONLY to declared work slot:")
    if flash_target is signed_out:
        _out("  #    (using the externally re-signed artifact — this is the one G5 verified)")
    _out(f'  fastboot -s <SERIAL> flash {work_slot} "{flash_target}"')
    _out("")
    _out("  # 2. Read back work slot (if your rescue/readback path supports it) and verify")
    _out(f"  #    SHA-256 == {sha256_file(flash_target)}")
    _out("  # 3. Cold-boot verify mirror image:")
    _out("  fastboot -s <SERIAL> reboot-bootloader")
    _out("")
    _out("  # 4. Install the SLTX slot module into the work slot (zero mirror re-flash):")
    if slot_ui_backend == "fbui_xaga":
        _out(
            f'  python scripts/slot_ctl.py --serial <SERIAL> --profile "{_rel_display(prof_path)}" '
            f"install-fbui --style xaga"
        )
        _out(
            f"  #    (slot_ui backend=fbui_xaga; slot offset=0x{SLTX_DEFAULT_OFF:X})"
        )
    else:
        _out(
            f'  python scripts/slot_ctl.py --serial <SERIAL> --profile "{_rel_display(prof_path)}" '
            f"install-fbui --style ambient --wait-ms 15000"
        )
        _out(
            f"  #    (Classic fallback: --style pro; slot offset=0x{SLTX_DEFAULT_OFF:X}, "
            f"AMBA offset=0x{amba_off_display:X})"
        )
    _out("")
    _out("BUILD-VERIFY: PASS")
    return 0


# ------------------------------------------------------------------ CLI parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="port_wizard.py",
        description="LK-Forge unified multi-device porting & build-verify wizard (offline; never flashes)",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    # doctor
    p_doc = sub.add_parser("doctor", help="Check Python deps, fastboot, clang/lld, .env.local, and policy files")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON output")
    p_doc.set_defaults(func=cmd_doctor)

    # list
    p_lst = sub.add_parser("list", help="List registered three-tier & flat device/firmware profiles")
    p_lst.add_argument("--stock", help="Optional stock LK image to match by SHA-256")
    p_lst.add_argument("--tiered-only", action="store_true", help="List only three-tier profiles/devices/ entries")
    p_lst.add_argument("--profiles-dir", help="Override profiles directory (for testing)")
    p_lst.add_argument("--json", action="store_true", help="Emit JSON output")
    p_lst.set_defaults(func=cmd_list)

    # init
    p_ini = sub.add_parser("init", help="Validate stock LK image and scaffold clean three-tier device/fw profile")
    p_ini.add_argument("--stock", required=True, help="Path to stock MTK LK image")
    p_ini.add_argument("--vendor", required=True, help="Vendor slug (e.g. vivo, xiaomi, oneplus)")
    p_ini.add_argument("--device", required=True, help="Device slug (e.g. iqoo-z8)")
    p_ini.add_argument("--fw", required=True, help="Firmware version slug (e.g. os5-v24)")
    p_ini.add_argument("--work-slot", default=DEFAULT_WORK_SLOT, help="Declared work slot (default: lk_a)")
    p_ini.add_argument("--fallback-slot", default=DEFAULT_FALLBACK_SLOT, help="Declared fallback slot (default: lk_b)")
    p_ini.add_argument("--soc", help="SoC slug (e.g. mt6896; auto-links profiles/soc/<soc>.toml if present)")
    p_ini.add_argument("--model", help="Human-readable device model name")
    p_ini.add_argument("--min-hole", type=int, default=256, help="Minimum all-zero cave size in bytes (default: 256)")
    p_ini.add_argument("--force", action="store_true", help="Overwrite existing device.toml / fw/<ver>.toml")
    p_ini.add_argument("--profiles-dir", help="Override profiles directory (for testing)")
    p_ini.set_defaults(func=cmd_init)

    # scan
    p_scn = sub.add_parser("scan", help="Read-only candidate probe for L1 API symbols and hook xrefs")
    p_scn.add_argument("--stock", required=True, help="Path to stock MTK LK image")
    p_scn.add_argument("--profile", help="Optional profile path to compare candidates against (never modified)")
    p_scn.add_argument("--device", help="Optional device '<vendor>/<device>' to compare against")
    p_scn.add_argument("--fw", help="Firmware version when using --device")
    p_scn.add_argument("--alias-base", help="Override LK alias_base VA (hex)")
    p_scn.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scn.set_defaults(func=cmd_scan)

    # build-verify
    p_bv = sub.add_parser(
        "build-verify",
        help="Validate profile, check placement, build mirror + SLTX slot modules, run gates & print safe flash commands",
    )
    p_bv.add_argument("--profile", help="Explicit profile TOML path (tiered or flat)")
    p_bv.add_argument("--device", help="Device selector '<vendor>/<device>' (e.g. vivo/iqoo-z8)")
    p_bv.add_argument("--fw", help="Firmware version slug (e.g. os5-v24)")
    p_bv.add_argument("--stock", help="Path to stock LK image (also enables SHA-256 auto-match)")
    p_bv.add_argument("--claims", help="Optional per-firmware claims.json (auto-discovers sibling <fw>.claims.json)")
    p_bv.add_argument("--overlay", help="Optional local TOML override")
    p_bv.add_argument("--no-write-guard", action="store_true", help="Disable fastboot write guard feature")
    p_bv.add_argument("--out-dir", help="Override output directory (default: out/<vendor>/<device>/<fw>/)")
    p_bv.add_argument("--allow-skip", action="append", choices=("G0", "G2", "G5"), help="Explicitly waive UNKNOWN gate")
    p_bv.add_argument("--strict-cave", action="store_true", help="Reject any unverified cave even if unused")
    p_bv.add_argument("--skip-slots", action="store_true", help="Skip building SLTX slot modules")
    p_bv.add_argument("--skip-gates", action="store_true", help="Skip offline verification gates")
    p_bv.set_defaults(func=cmd_build_verify)

    return ap


def main(argv: list[str] | None = None) -> int:
    _harden_streams()
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

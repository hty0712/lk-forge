#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/run_all.py -- lk-forge one-command offline integrity gate (UTF-8 output).

Runs 16 mandatory self-contained offline checks (zero external disk dependency, zero device)
plus 2 stock-image-conditional checks (EMU_V24 for Z8, EMU_XAGA for xaga) when a local stock
base image is configured via .env.local or LK_FORGE_STOCK_IMG / LK_FORGE_XAGA_IMG:
  1. CHECK_SKELETON        -- six-layer structure + core files
  2. PUBLIC_GUARD          -- zero deny-token hashes, zero non-public addr fingerprints, zero old hardcoded paths
  3. DIFF_GATE_SELFTEST    -- generic data-driven diff gate positive + negative controls
  4. SLOT_POLICY_TEST      -- slot policy validation + builder work-slot embedding negative controls
  5. FAILCLOSED_AND_PARITY -- fbui_pro hash parity, fail-closed symbols, 30/30 TOML parity, slot_policy swap
  6. FETCH_STRICT_0X       -- Unicorn ARM64 strict 0x fetch parser positive + 18 negative controls
  7. TOOLCHAIN_PR2_TEST    -- --overlay slot swap, unified --fastboot errors, claims two_zone_loader
  8. MANIFEST_SELFTEST     -- reproducible release SHA-256 manifest generate/verify + negative controls
  9. PORT_WIZARD_TEST      -- 3-tier profile loader, port_wizard CLI, fail-closed checks & sanitized tools
  10. EMU_FBBOOT           -- self-contained Unicorn ARM64 fastboot boot + real reg_tramp_0x680 chain
  11. EMU_FBBOOT_AVB       -- fastboot boot mblock staging + AvbOps->get_preloaded_partition gate
  12. EMU_WRITE_GUARD      -- Block 3A POLICY-aware & [slot_policy]-aware fastboot write guard
  13. EMU_ARM32_Y7S        -- ARMv7 (32-bit) synthetic + clang SLTX Unicorn gate
  14. EMU_FBUI_XAGA        -- xaga fbui boot-menu slot module (Unicorn, no image needed)
  15. SLOT_UI_BACKEND      -- [slot_ui] backend registry contract (fbui_pro vs fbui_xaga)
  16. LK32_CTL_TEST        -- ARMv7 slot control helper self-test
  +1. EMU_V24 (conditional)  -- pure-stock Z8 orchestrate build + full v24 Unicorn lifecycle
  +1. EMU_XAGA (conditional) -- xaga mirror hooks + slot module on the local stock image

Exit code: 0 iff all non-skipped checks pass; 1 otherwise.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHECKS = [
    ("CHECK_SKELETON", [sys.executable, str(ROOT / "scripts" / "check_skeleton.py")]),
    ("PUBLIC_GUARD", [sys.executable, str(ROOT / "verify" / "check_public.py")]),
    ("DIFF_GATE_SELFTEST", [sys.executable, str(ROOT / "verify" / "diff_gate.py"), "--selftest"]),
    ("SLOT_POLICY_TEST", [sys.executable, str(ROOT / "scripts" / "test_slot_policy.py")]),
    ("FAILCLOSED_AND_PARITY", [sys.executable, str(ROOT / "verify" / "test_failclosed_and_parity.py")]),
    ("FETCH_STRICT_0X", [sys.executable, str(ROOT / "verify" / "test_fetch_strict_0x.py")]),
    ("TOOLCHAIN_PR2_TEST", [sys.executable, str(ROOT / "scripts" / "test_toolchain_pr2.py")]),
    ("MANIFEST_SELFTEST", [sys.executable, str(ROOT / "scripts" / "gen_manifest.py"), "--selftest"]),
    ("PORT_WIZARD_TEST", [sys.executable, str(ROOT / "verify" / "test_port_wizard.py")]),
    ("EMU_FBBOOT", [sys.executable, str(ROOT / "verify" / "emu_fbboot.py")]),
    ("EMU_FBBOOT_AVB", [sys.executable, str(ROOT / "verify" / "emu_fbboot_avb.py")]),
    ("EMU_WRITE_GUARD", [sys.executable, str(ROOT / "verify" / "emu_write_guard.py")]),
    ("EMU_ARM32_Y7S", [sys.executable, str(ROOT / "verify" / "emu_arm32_y7s.py")]),
    ("EMU_FBUI_XAGA", [sys.executable, str(ROOT / "verify" / "emu_fbui_xaga.py")]),
    ("SLOT_UI_BACKEND", [sys.executable, str(ROOT / "verify" / "test_slot_ui_backend.py")]),
    ("LK32_CTL_TEST", [sys.executable, str(ROOT / "scripts" / "lk32_ctl.py"), "--self-test"]),
]


def _harden_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _find_local_stock_img() -> Path | None:
    for k in ("LK_FORGE_STOCK_IMG", "LK_STOCK_IMG", "BASE_IMAGE"):
        env_p = os.environ.get(k)
        if env_p and Path(env_p).is_file():
            return Path(env_p)
    env_file = ROOT / ".env.local"
    if env_file.is_file():
        kv: dict[str, str] = {}
        for raw in env_file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")
        for k in ("LK_FORGE_STOCK_IMG", "LK_STOCK_IMG", "BASE_IMAGE"):
            v = kv.get(k)
            if v and Path(v).is_file():
                return Path(v)
    return None


def _find_xaga_stock_img() -> Path | None:
    """Locate the local xaga (MT6895) stock LK image for verify/emu_xaga.py."""
    keys = ("LK_FORGE_XAGA_IMG", "LK_XAGA_IMG")
    for k in keys:
        env_p = os.environ.get(k)
        if env_p and Path(env_p).is_file():
            return Path(env_p)
    env_file = ROOT / ".env.local"
    if env_file.is_file():
        for raw in env_file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() in keys:
                p = Path(v.strip().strip('"').strip("'"))
                if p.is_file():
                    return p
    return None


def _run_cmd(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    for line in (p.stdout or "").splitlines():
        print("  " + line)
    if p.stderr:
        for line in p.stderr.splitlines():
            print("  ERR: " + line)
    return p


def main() -> int:
    _harden_streams()
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    total_steps = len(CHECKS) + 2
    print("=" * 72)
    print(f"lk-forge integrity gate: run_all.py ({len(CHECKS)} mandatory + 2 stock-conditional)")
    print(f"root: {ROOT}")
    print("=" * 72)

    failed: list[str] = []
    skipped: list[str] = []
    for idx, (name, cmd) in enumerate(CHECKS, 1):
        print(f"\n[{idx}/{total_steps}] {name}")
        p = _run_cmd(cmd, env)
        status = "PASS" if p.returncode == 0 else "FAIL"
        print(f"  => exit={p.returncode} {status}")
        if p.returncode != 0:
            failed.append(name)

    # Optional stock-backed end-to-end check: build from pure stock + run verify/emu_v24.py
    v24_idx = len(CHECKS) + 1
    xaga_idx = len(CHECKS) + 2
    print(f"\n[{v24_idx}/{total_steps}] EMU_V24 (pure-stock build + Unicorn lifecycle)")
    stock_img = _find_local_stock_img()
    if stock_img is None:
        print("  SKIP (no local stock image configured via LK_FORGE_STOCK_IMG / .env.local)")
        skipped.append("EMU_V24")
    else:
        with tempfile.TemporaryDirectory() as td:
            out_img = Path(td) / "v24-stock-built.img"
            pb = _run_cmd(
                [
                    sys.executable,
                    str(ROOT / "build" / "orchestrate.py"),
                    "--profile",
                    str(ROOT / "profiles" / "z8-v24-public.toml"),
                    "--base",
                    str(stock_img),
                    "--out",
                    str(out_img),
                ],
                env,
            )
            if pb.returncode != 0:
                print(f"  => orchestrate exit={pb.returncode} FAIL")
                failed.append("EMU_V24")
            else:
                pe = _run_cmd(
                    [sys.executable, str(ROOT / "verify" / "emu_v24.py"), "--img", str(out_img)],
                    env,
                )
                status = "PASS" if pe.returncode == 0 else "FAIL"
                print(f"  => exit={pe.returncode} {status}")
                if pe.returncode != 0:
                    failed.append("EMU_V24")

    # Optional stock-backed xaga check: mirror patches + fbui slot module emulation
    print(f"\n[{xaga_idx}/{total_steps}] EMU_XAGA (xaga mirror hooks + slot module)")
    xaga_img = _find_xaga_stock_img()
    if xaga_img is None:
        print("  SKIP (no local xaga stock image configured via LK_FORGE_XAGA_IMG / .env.local)")
        skipped.append("EMU_XAGA")
    else:
        px = _run_cmd(
            [sys.executable, str(ROOT / "verify" / "emu_xaga.py"), "--img", str(xaga_img)],
            env,
        )
        status = "PASS" if px.returncode == 0 else "FAIL"
        print(f"  => exit={px.returncode} {status}")
        if px.returncode != 0:
            failed.append("EMU_XAGA")

    print("\n" + "=" * 72)
    ran = total_steps - len(skipped)
    passed = ran - len(failed)
    skip_note = f", {len(skipped)} SKIP ({', '.join(skipped)})" if skipped else ""
    print(f"RESULT: {passed}/{ran} PASS, {len(failed)} FAIL{skip_note}")
    if failed:
        print("FAILED: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

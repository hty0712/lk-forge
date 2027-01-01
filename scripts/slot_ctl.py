#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/slot_ctl.py -- Host-side M3 two-zone slot installer, POLICY controller & runner.

Examples (zero mirror re-flash):
  python scripts/slot_ctl.py --serial <SN> policy --enable --dbglog on
  python scripts/slot_ctl.py --serial <SN> policy --enable --brand off
  python scripts/slot_ctl.py --serial <SN> policy --enable --ticket 1
  python scripts/slot_ctl.py --serial <SN> install-fbui --style pro --wait-ms 15000
  python scripts/slot_ctl.py --serial <SN> run
"""
from __future__ import annotations

import argparse
import re
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.fbui_ambient import (
    AMBIENT_ASSET_OFF,
    DEFAULT_DEVICE_MODEL,
    DEFAULT_DEVICE_SOC,
    build_ambient_asset_blob,
    build_fbui_ambient_module,
    load_device_info_from_profile,
    validate_ambient_asset_off,
)
from core.fbui_pro import build_fbui_pro_module
from core.m3_payloads import (
    build_fbui_abl_module,
    build_fbui_min_module,
    build_info_module,
    build_slotrun_payload,
    build_slotwrite_payload,
    load_syms_from_profile,
)
from core.paths import (
    default_fastboot as _default_fastboot,
    env_with_fastboot,
    host_path_for_exe,
    resolve_fastboot,
    resolve_path,
    stage_dir_for,
    work_root,
)
from core.policy import (
    DEFAULT_POLICY_FLAGS,
    FLAG_AOD_DISABLE,
    FLAG_AUTO_BOOT,
    FLAG_BOOT_BANNER,
    FLAG_BRAND_LOCKUP,
    FLAG_DEBUG_LOG,
    FLAG_FALLBACK_RO,
    FLAG_FBUI_FOOTER,
    FLAG_LOCK_BADGE,
    FLAG_MODE_BANNER,
    FLAG_OVERLAY_VISUAL,
    FLAG_PRELOADER_RO,
    FLAG_SLOT_EXEC,
    FLAG_UI_CLASSIC,
    POLICY_DEFAULT_OFF,
    POLICY_SIZE,
    decode_policy,
    decode_policy_flags,
    encode_policy,
    expand_legacy_overlay,
    sync_legacy_banner_bit,
)
from core.slot_policy import (
    load_merged_profile,
    load_slot_policy,
    refuse_fallback_write,
    resolve_work_slot,
)
from core.slot_ui import SlotUiError, build_primary_sltx
from core.slotfmt import SLTX_DEFAULT_OFF, pack_slot_module

SN_WANT_RE = re.compile(r'^SN_WANT\s*=\s*"([^"]+)"', re.M)


def default_fastboot() -> Path:
    return _default_fastboot()


def _resolve_profile_arg(raw: str) -> Path:
    p = resolve_path(raw)
    if p.is_file():
        return p
    cand = ROOT / raw
    return cand if cand.is_file() else p


def _load_merged_device_info(profile: Path, overlay: Path | None = None) -> dict[str, object]:
    if overlay is None:
        return load_device_info_from_profile(profile)
    prof = load_merged_profile(profile, overlay)
    model = DEFAULT_DEVICE_MODEL
    soc = DEFAULT_DEVICE_SOC
    asset_off = AMBIENT_ASSET_OFF
    dev = prof.get("device") or {}
    if isinstance(dev, dict):
        if dev.get("model"):
            model = str(dev["model"]).strip()
        if dev.get("soc"):
            soc = str(dev["soc"]).strip()
        if "ambient_asset_off" in dev and dev["ambient_asset_off"] is not None:
            asset_off = validate_ambient_asset_off(int(dev["ambient_asset_off"]))
    return {"model": model, "soc": soc, "ambient_asset_off": asset_off}


def default_fetch_tool() -> Path:
    return work_root() / "iqooz8-uefi-2026-11-02" / "tools" / "fetchfast_pull_private.py"


def fetch_bound_serial(fetch_tool: Path) -> str | None:
    pull = fetch_tool.parent / "fetch_pull.py"
    if not pull.is_file():
        return None
    match = SN_WANT_RE.search(pull.read_text(encoding="utf-8", errors="replace"))
    return match.group(1) if match else None


def run_stg1(
    fb: Path,
    serial: str,
    payload: bytes,
    timeout: int = 60,
    stage_dir: str | Path | None = None,
) -> tuple[int, str]:
    """Send `payload` via `fastboot stage` + `oem stg1 r`.

    `fastboot stage <file>` opens the file in the *fastboot binary's* address
    space, so on WSL with a Windows fastboot.exe the payload must be written to
    a drvfs path and passed as a Windows path (see core.paths.stage_dir_for).
    """
    sdir, sdir_err = stage_dir_for(fb, stage_dir)
    if sdir is None:
        return 2, "[stage dir] " + sdir_err
    with tempfile.NamedTemporaryFile(
        prefix="m3stg1_", suffix=".bin", dir=str(sdir), delete=False
    ) as tf:
        tf.write(payload)
        tmp_path = Path(tf.name)
    try:
        stage_arg = host_path_for_exe(tmp_path)
        p1 = subprocess.run(
            [str(fb), "-s", serial, "stage", stage_arg],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        out1 = (p1.stdout or "") + (p1.stderr or "")
        if p1.returncode != 0:
            return p1.returncode, "[stage failed]\n" + out1
        p2 = subprocess.run(
            [str(fb), "-s", serial, "oem", "stg1", "r"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        out2 = (p2.stdout or "") + (p2.stderr or "")
        return p2.returncode, out1.strip() + "\n" + out2.strip()
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


# ---- EVT_REMOTE_CMD (7) host helper -------------------------------------
REMOTE_CMD_PING = 0x1
REMOTE_CMD_STATUS = 0x3
REMOTE_CMD_UI_STATE = 0x4
REMOTE_CMD_EXPDB_BASE = 0x100

REMOTE_ALIASES = {
    "ping": REMOTE_CMD_PING,
    "status": REMOTE_CMD_STATUS,
    "ui": REMOTE_CMD_UI_STATE,
    "ui-state": REMOTE_CMD_UI_STATE,
}


def _parse_u32_token(raw: str, *, what: str) -> int:
    """Strict `0x<hex>` / decimal -> u32 (fail-closed before touching fastboot)."""
    t = raw.strip()
    if not t:
        raise ValueError(f"{what}: empty value")
    if t.lower().startswith("0x"):
        if len(t) - 2 > 8 or not t[2:]:
            raise ValueError(f"{what}: invalid 32-bit hex value {raw!r}")
        val = int(t, 16)
    elif t.isdigit():
        val = int(t, 10)
    else:
        raise ValueError(f"{what}: invalid value {raw!r}")
    if not (0 <= val <= 0xFFFFFFFF):
        raise ValueError(f"{what}: {raw!r} out of u32 range")
    return val


def parse_remote_arg(raw: str) -> int:
    """Map `ping|status|ui|expdb:<page>|0x<hex>|decimal` to an EVT_REMOTE_CMD u32.

    The device side is the authority on sub-command support and on the `expdb`
    page bound: an unsupported / out-of-range value comes back as a declined
    dispatch (`LKF: rcmd declined`) rather than being silently accepted here.
    """
    t = raw.strip()
    if not t:
        raise ValueError("remote: empty argument")
    low = t.lower()
    if low in REMOTE_ALIASES:
        return REMOTE_ALIASES[low]
    for prefix in ("expdb:", "expdb-page:", "expdb_page:"):
        if low.startswith(prefix):
            page = _parse_u32_token(t[len(prefix):], what="expdb page")
            if page > 0xFFFFFFFF - REMOTE_CMD_EXPDB_BASE:
                raise ValueError(f"expdb page {page} out of range")
            return REMOTE_CMD_EXPDB_BASE + page
    val = _parse_u32_token(t, what="remote")
    if val == 0:
        raise ValueError("remote: command 0 is not a defined EVT_REMOTE_CMD")
    return val


def run_fb_cmd(fb: Path, serial: str, args: list[str], timeout: int = 30) -> tuple[int, str]:
    """Run one fastboot command and return (rc, merged output)."""
    cmd = [str(fb), "-s", serial, *args]
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 2, f"[timeout] {' '.join(cmd)}"
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()


def _apply_bit(flags: int, bit: int, choice: str | None) -> int:
    if choice is None:
        return flags
    if choice == "on":
        return flags | bit
    return flags & ~bit


def _read_policy_via_fetch(
    serial: str,
    work_slot: str,
    fastboot: Path,
    stage_dir: str | Path | None = None,
) -> bytes | None:
    """Read the POLICY page with the *standard* `fastboot fetch <slot>`.

    Portable fallback for devices without the Z8-private pull tool: fetch the
    whole work slot (8 MiB, ~1.5 s) and slice POLICY out of it.  Needs the
    device's `fetch:` handler (LK-Forge mirror) and, for a Windows fastboot.exe
    on WSL, a drvfs staging directory (same rule as `fastboot stage`).
    """
    sdir, _err = stage_dir_for(fastboot, stage_dir)
    if sdir is None:
        return None
    tmp = Path(sdir) / f"slotctl_{serial}_{os.getpid()}.img"
    cmd = [str(fastboot), "-s", serial, "fetch", work_slot,
           host_path_for_exe(tmp)]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    try:
        if proc.returncode != 0 or not tmp.is_file():
            return None
        blob = tmp.read_bytes()
        if len(blob) < POLICY_DEFAULT_OFF + POLICY_SIZE:
            return None
        return blob[POLICY_DEFAULT_OFF:POLICY_DEFAULT_OFF + POLICY_SIZE]
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def read_current_policy(
    serial: str,
    fetch_tool: Path,
    work_slot: str,
    *,
    fastboot: Path | None = None,
    stage_dir: str | Path | None = None,
) -> tuple[dict | None, str]:
    """Read the live 32 B POLICY page. Returns (decoded_or_none, error)."""
    if not fetch_tool.is_file():
        if fastboot is not None:
            raw = _read_policy_via_fetch(serial, work_slot, fastboot, stage_dir)
            if raw is not None:
                return decode_policy(raw), ""
            return None, (
                f"neither the private fetch tool ({fetch_tool}) nor the standard "
                f"`fastboot fetch {work_slot}` could read POLICY"
            )
        return None, f"fetch tool not found: {fetch_tool}"
    bound = fetch_bound_serial(fetch_tool)
    if not bound:
        return None, f"could not read fetch-tool serial binding from {fetch_tool.parent / 'fetch_pull.py'}"
    if serial != bound:
        return None, (
            f"--serial {serial} does not match fetch tool binding {bound}; "
            "fetchfast_pull_private.py has no --serial and would read a different device"
        )
    with tempfile.TemporaryDirectory(prefix="m3pol_") as td:
        out_path = Path(td) / "policy.bin"
        proc = subprocess.run(
            [
                sys.executable,
                str(fetch_tool),
                work_slot,
                str(out_path),
                "--offset",
                hex(POLICY_DEFAULT_OFF),
                "--len",
                hex(POLICY_SIZE),
                "--quiet",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env_with_fastboot(fastboot),
            timeout=30,
        )
        if proc.returncode != 0 or not out_path.is_file():
            detail = ((proc.stdout or "") + (proc.stderr or "")).strip()
            return None, "POLICY fetch failed" + (f": {detail}" if detail else "")
        raw = out_path.read_bytes()
    decoded = decode_policy(raw)
    if not decoded["valid"]:
        return decoded, ""
    return decoded, ""


def build_policy_bytes(args: argparse.Namespace, current: dict | None) -> bytes:
    if args.disable:
        return encode_policy(flags=0, active_slot=0, boot_ticket=0)
    if args.corrupt_crc:
        raw = bytearray(encode_policy(flags=FLAG_SLOT_EXEC, active_slot=0, boot_ticket=0))
        raw[8] ^= 0x02
        return bytes(raw)

    if current and current.get("valid"):
        flags = expand_legacy_overlay(int(current["flags"]))
        ticket = int(current["boot_ticket"])
        active_slot = int(current["active_slot"])
    else:
        # Fresh page: overlays on, write guards (bit8/bit9) on, Ambient UI (bit10=0), ticket 0.
        flags = DEFAULT_POLICY_FLAGS
        ticket = 0
        active_slot = 0

    flags |= FLAG_SLOT_EXEC
    flags = _apply_bit(flags, FLAG_AUTO_BOOT, args.autoboot)
    flags = _apply_bit(flags, FLAG_DEBUG_LOG, args.dbglog)
    if args.banner == "on":
        flags |= FLAG_BOOT_BANNER | FLAG_OVERLAY_VISUAL
    elif args.banner == "off":
        flags &= ~(FLAG_BOOT_BANNER | FLAG_OVERLAY_VISUAL)
    flags = _apply_bit(flags, FLAG_LOCK_BADGE, args.lock)
    flags = _apply_bit(flags, FLAG_BRAND_LOCKUP, args.brand)
    flags = _apply_bit(flags, FLAG_MODE_BANNER, args.mode_banner)
    flags = _apply_bit(flags, FLAG_FBUI_FOOTER, args.footer)
    flags = _apply_bit(flags, FLAG_FALLBACK_RO, getattr(args, "fallback_ro", None))
    flags = _apply_bit(flags, FLAG_PRELOADER_RO, getattr(args, "preloader_ro", None))
    ui_choice = getattr(args, "ui", None)
    if ui_choice == "classic":
        flags |= FLAG_UI_CLASSIC
    elif ui_choice == "ambient":
        flags &= ~FLAG_UI_CLASSIC
    aod_choice = getattr(args, "aod", None)
    if aod_choice == "off":
        flags |= FLAG_AOD_DISABLE
    elif aod_choice == "on":
        flags &= ~FLAG_AOD_DISABLE
    flags = sync_legacy_banner_bit(flags)
    if args.ticket is not None:
        ticket = max(0, args.ticket)
    return encode_policy(flags=flags, active_slot=active_slot, boot_ticket=ticket)


SLOTWRITE_CHUNK_MAX = 0x10000


def build_ambient_install_plan(
    syms: dict[str, int],
    *,
    work_slot: str,
    wait_ms: int = 15000,
    device_model: str = DEFAULT_DEVICE_MODEL,
    device_soc: str = DEFAULT_DEVICE_SOC,
    asset_off: int = AMBIENT_ASSET_OFF,
) -> list[tuple[str, int, bytes]]:
    """Build ordered (label, offset, stg1_payload) writes for Ambient v9.2 (AMBA@asset_off + SLTX@0x700000).

    AMBA v2 is written in <=64 KiB readback-verified chunks BEFORE SLTX so an interrupted transfer
    never leaves an active SLTX pointing at an unpopulated asset pack.
    """
    asset_off = validate_ambient_asset_off(asset_off)
    amba = build_ambient_asset_blob()
    plan: list[tuple[str, int, bytes]] = []
    total_chunks = (len(amba) + SLOTWRITE_CHUNK_MAX - 1) // SLOTWRITE_CHUNK_MAX
    for idx in range(total_chunks):
        start = idx * SLOTWRITE_CHUNK_MAX
        chunk = amba[start : start + SLOTWRITE_CHUNK_MAX]
        off = asset_off + start
        pl = build_slotwrite_payload(syms, off, chunk, part=work_slot)
        plan.append((f"AMBA chunk {idx + 1}/{total_chunks} ({len(chunk)} B)", off, pl))
    body = build_fbui_ambient_module(
        interactive_ms=max(0, wait_ms),
        work_slot=work_slot,
        symbols=syms,
        device_model=device_model,
        device_soc=device_soc,
        asset_off=asset_off,
    )
    pkg = pack_slot_module(body)
    plan.append((f"SLTX module ({len(pkg)} B)", SLTX_DEFAULT_OFF, build_slotwrite_payload(syms, SLTX_DEFAULT_OFF, pkg, part=work_slot)))
    return plan


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="lk-forge M3 slot installer & POLICY controller")
    ap.add_argument("--serial", required=True, help="Target fastboot device serial (-s)")
    ap.add_argument("--profile", default="profiles/z8-v24-public.toml")
    ap.add_argument("--overlay", default=None, help="Optional local TOML overlay (merged like orchestrate.py)")
    ap.add_argument("--work-slot", default=None, help="Override profile work slot: lk_a or lk_b")
    ap.add_argument(
        "--fastboot",
        default=None,
        help="Path to fastboot binary (default: LK_FORGE_FASTBOOT -> vendored -> PATH)",
    )
    ap.add_argument("--fetch-tool", default=str(default_fetch_tool()), help="Read-only POLICY fetch tool")
    ap.add_argument(
        "--stage-dir",
        default=None,
        help=(
            "Directory for `fastboot stage` payloads (default: system temp). "
            "Required to be visible to the fastboot binary: with a Windows "
            "fastboot.exe on WSL pass a /mnt/<drive>/... directory (or set "
            "LK_FORGE_STAGE_DIR)."
        ),
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pol = sub.add_parser("policy", help="Read-modify-write POLICY switch page on the work slot")
    g = p_pol.add_mutually_exclusive_group(required=True)
    g.add_argument("--enable", action="store_true", help="Enable slot execution (FLAG_SLOT_EXEC)")
    g.add_argument("--disable", action="store_true", help="Disable all switches (flags=0)")
    g.add_argument("--corrupt-crc", action="store_true", help="Write bad-CRC POLICY (negative test)")
    p_pol.add_argument("--autoboot", choices=("on", "off"), default=None, help="Toggle FLAG_AUTO_BOOT (bit1)")
    p_pol.add_argument("--dbglog", choices=("on", "off"), default=None, help="Toggle FLAG_DEBUG_LOG (bit2)")
    p_pol.add_argument("--banner", choices=("on", "off"), default=None,
                       help="Legacy master for lock + LK-Forge + mode banner (bit3)")
    p_pol.add_argument("--lock", choices=("on", "off"), default=None, help="Toggle FLAG_LOCK_BADGE (bit4)")
    p_pol.add_argument("--brand", choices=("on", "off"), default=None, help="Toggle FLAG_BRAND_LOCKUP (bit5)")
    p_pol.add_argument("--mode-banner", choices=("on", "off"), default=None, help="Toggle FLAG_MODE_BANNER (bit6)")
    p_pol.add_argument("--footer", choices=("on", "off"), default=None,
                       help="Toggle FLAG_FBUI_FOOTER (bit7; CLI/compile only, hidden from UI)")
    p_pol.add_argument("--fallback-ro", choices=("on", "off"), default=None,
                       help="Toggle FLAG_FALLBACK_RO (bit8; fallback slot read-only guard, default on)")
    p_pol.add_argument("--preloader-ro", choices=("on", "off"), default=None,
                       help="Toggle FLAG_PRELOADER_RO (bit9; preloader write guard, default on)")
    p_pol.add_argument("--ui", choices=("ambient", "classic"), default=None,
                       help="Select UI theme via FLAG_UI_CLASSIC (bit10: ambient=0, classic=1)")
    p_pol.add_argument("--aod", choices=("on", "off"), default=None,
                       help="Toggle AMOLED burn-in saver via FLAG_AOD_DISABLE (bit11: on=0, off=1)")
    p_pol.add_argument("--ticket", type=int, default=None, help="One-shot normal boot_ticket count")
    p_pol.add_argument("--fresh", action="store_true",
                       help="Skip reading the current POLICY page and start from defaults")

    p_inf = sub.add_parser("install-info", help="Pack & install a zero-hardcoded-addr INFO demo module")
    p_inf.add_argument("message", help="Short ASCII message to print from slot module")

    p_fb = sub.add_parser("install-fbui", help="Pack & install PIC fbui status screen module to slot")
    p_fb.add_argument("--style", choices=("ambient", "pro", "abl", "min", "xaga"), default="pro",
                      help="ambient=Deep Space Aurora v9.2 + Classic fallback; pro=8x16 Classic ABL (default); "
                           "abl/min=stock-ABL look; xaga=xaga boot-menu renderer (core/fbui_xaga.py)")
    p_fb.add_argument("--wait-ms", type=int, default=15000,
                      help="Interactive key-polling idle timeout in ms for style=pro (0=draw once & return)")

    p_rem = sub.add_parser(
        "remote",
        help="Dispatch EVT_REMOTE_CMD (7) with `oem stg1 remote 0x<hex>`",
    )
    p_rem.add_argument(
        "remote_arg",
        help="ping | status | ui | expdb:<page> | 0x<hex> | <decimal> "
             "(device answers through fastboot INFO lines)",
    )

    p_run = sub.add_parser("run", help="Run slot module via POLICY + SLTX loader")
    p_run.add_argument("--timeout", type=int, default=60, help="Host fastboot wait timeout in seconds")

    a = ap.parse_args(argv)
    profile = _resolve_profile_arg(a.profile)
    overlay = _resolve_profile_arg(a.overlay) if a.overlay else None
    try:
        policy = load_slot_policy(profile, overlay_path=overlay)
        work_slot = resolve_work_slot(profile, a.work_slot, overlay_path=overlay)
        refuse_fallback_write(work_slot, policy["fallback"])
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}")
        return 2
    ov_tag = f" overlay={overlay.name}" if overlay else ""
    print(
        f"[slot_ctl] work={work_slot} fallback={policy['fallback']} "
        f"profile={profile.name}{ov_tag}"
    )
    try:
        syms = load_syms_from_profile(profile, overlay_path=overlay)
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}")
        return 2
    fb, fb_err = resolve_fastboot(a.fastboot)
    if fb is None:
        print(f"ERROR: {fb_err}")
        return 2

    timeout = 60
    if a.cmd == "policy":
        current = None
        if a.enable and not a.fresh:
            current, err = read_current_policy(
                a.serial, Path(a.fetch_tool), work_slot, fastboot=fb,
                stage_dir=a.stage_dir,
            )
            if err:
                print(f"ERROR: {err}")
                print("Refuse to rewrite POLICY without a current-page read. Re-run with --fresh to start from defaults.")
                return 2
        raw = build_policy_bytes(a, current)
        decoded = decode_policy(raw)
        fview = decode_policy_flags(decoded["flags"])
        print(
            f"[slot_ctl] policy flags=0x{decoded['flags']:X} ticket={decoded['boot_ticket']} "
            f"slot={decoded['active_slot']} ro_fb={int(fview['fallback_ro'])} "
            f"ro_pl={int(fview['preloader_ro'])} ui={fview['ui_theme']} aod={int(fview['aod_enabled'])}"
        )
        pl = build_slotwrite_payload(syms, POLICY_DEFAULT_OFF, raw, part=work_slot)
    elif a.cmd == "install-info":
        pkg = pack_slot_module(build_info_module(a.message))
        pl = build_slotwrite_payload(syms, SLTX_DEFAULT_OFF, pkg, part=work_slot)
    elif a.cmd == "install-fbui":
        if a.style == "ambient":
            dev_info = _load_merged_device_info(profile, overlay)
            plan = build_ambient_install_plan(
                syms,
                work_slot=work_slot,
                wait_ms=a.wait_ms,
                device_model=str(dev_info["model"]),
                device_soc=str(dev_info["soc"]),
                asset_off=int(dev_info["ambient_asset_off"]),
            )
            for label, off, step_pl in plan:
                print(f"[slot_ctl] install-fbui(ambient) {label} -> {work_slot}@0x{off:X} ({len(step_pl)} B)")
                rc, out = run_stg1(
                    fb, a.serial, step_pl, timeout=timeout, stage_dir=a.stage_dir
                )
                print(out)
                if rc != 0:
                    return rc
            return 0
        if a.style == "xaga":
            # core/fbui_xaga.py reads the stock boot-menu item table at runtime,
            # so the package needs no profile symbols (same builder build-verify uses).
            try:
                pkg, body_len = build_primary_sltx("fbui_xaga", work_slot=work_slot)
            except SlotUiError as exc:
                print(f"ERROR: {exc}")
                return 1
            print(f"[slot_ctl] install-fbui(xaga) body={body_len} B sltx={len(pkg)} B")
        elif a.style == "pro":
            body = build_fbui_pro_module(interactive_ms=max(0, a.wait_ms), work_slot=work_slot, symbols=syms)
        elif a.style == "abl":
            body = build_fbui_abl_module()
        else:
            body = build_fbui_min_module()
        if a.style != "xaga":
            pkg = pack_slot_module(body)
        pl = build_slotwrite_payload(syms, SLTX_DEFAULT_OFF, pkg, part=work_slot)
    elif a.cmd == "remote":
        try:
            cmd_val = parse_remote_arg(a.remote_arg)
        except ValueError as exc:
            print(f"ERROR: {exc}")
            return 2
        print(
            f"[slot_ctl] remote {a.remote_arg!r} -> EVT_REMOTE_CMD 0x{cmd_val:X}"
        )
        rc, out = run_fb_cmd(
            fb, a.serial, ["oem", "stg1", f"remote 0x{cmd_val:x}"], timeout=30
        )
        print(out)
        return rc
    elif a.cmd == "run":
        pl = build_slotrun_payload(syms, part=work_slot)
        timeout = a.timeout
    else:
        return 2

    print(f"[slot_ctl] cmd={a.cmd} payload={len(pl)} B -> device {a.serial}")
    rc, out = run_stg1(fb, a.serial, pl, timeout=timeout, stage_dir=a.stage_dir)
    print(out)
    return rc


if __name__ == "__main__":
    sys.exit(main())

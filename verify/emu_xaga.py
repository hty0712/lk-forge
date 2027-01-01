#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_xaga.py -- Unicorn offline checks for the xaga (MT6895) mirror zone.

Runs three self-contained suites against a local xaga base image (never a device):

  A. write guard   -- core/mirror_xaga.py guard body (hooks `bl get_dl_policy`):
                      POLICY aware, fail-closed on corrupt/missing POLICY,
                      unrelated partitions always allowed, stock deny preserved.
  B. slot loader   -- EVT_EARLY_INIT lifecycle: POLICY + SLTX verify, memalign
                      2 MiB arena, 2 MiB block flipped to RO+X, slot_entry args.
  C. event plumbing-- dputc dispatcher (platform_dputc replay + slot callback),
                      reboot-ticket dispatcher (set_nonrst2 replay + EVT 6).
  I. fastboot gate -- L0 forced-fastboot gate hooked at mt_boot_init's
                      get_boot_mode() call: mode passthrough, crash catch,
                      POLICY ticket / AUTO_BOOT channels, fail-closed paths.
  J. remote cmd    -- `oem stg1 remote 0x<hex>`: strict parse + EVT_REMOTE_CMD.
  K. panic takeover-- `_panic`'s platform_halt(HALT) call -> log marker + NONRST2
                      fastboot mark + SW reset (no more watchdog-less spin).
  L. orange delay  -- POLICY-gated shortening of the 5 s boot-state warning wait.

Usage:
    python verify/emu_xaga.py --img /path/to/lk-fix12-verified.img
    LK_FORGE_XAGA_IMG=... python verify/emu_xaga.py

Exit code 0 iff every suite passes.
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UcError  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4,
)

from core.lkprofile import MtkLkImage  # noqa: E402
from core.policy import encode_policy  # noqa: E402
from core.slotfmt import pack_slot_module  # noqa: E402
import core.mirror_xaga as MX  # noqa: E402

ALIAS = MX.ALIAS
IMG_SIZE = 0x200000
STACK = 0xFFFF000060800000
STACK_SIZE = 0x40000
SCRATCH = 0xFFFF000061000000
ARENA = 0xFFFF000062000000
PT_L1 = 0xFFFF000062800000
PT_L2 = 0xFFFF000062801000


def load_patched_payload(img_path: Path) -> bytes:
    img = MtkLkImage(img_path)
    payload = bytearray(img.payload)
    for _name, spec in MX.emit_all_xaga_patches().items():
        off = int(spec["body_off"])
        data = bytes.fromhex(spec["write"])
        payload[off : off + len(data)] = data
    return bytes(payload)


def _cstr(uc, addr, n=32) -> bytes:
    return bytes(uc.mem_read(addr, n)).split(b"\x00")[0]


def _new_uc(payload: bytes) -> Uc:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(ALIAS, IMG_SIZE)
    uc.mem_write(ALIAS, payload)
    uc.mem_map(STACK - STACK_SIZE, STACK_SIZE)
    uc.mem_map(SCRATCH, 0x20000)
    return uc


# ----------------------------------------------------------------- suite A: guard
PRINT_CB_HEAD_OFF = 0xC33A0       # payload .data: __debug_stdio_write print-callback ring head


def suite_guard(payload: bytes) -> list[str]:
    failures: list[str] = []
    state = {"policy": b"", "dl": 1, "out": ""}

    uc = _new_uc(payload)
    # Hook the print-callback ring (models log_store_cb: the sink that copies
    # __debug_stdio_write output into the expdb log ring). A bare platform_dputc
    # call reaches UART only and therefore never appends to state["out"].
    cb_head = ALIAS + PRINT_CB_HEAD_OFF
    cb_node = SCRATCH + 0x300
    cb_fn = SCRATCH + 0x340
    uc.mem_write(cb_head, struct.pack("<QQ", cb_node, cb_node))
    uc.mem_write(cb_node, struct.pack("<QQQ", cb_head, cb_head, cb_fn))

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_BIO_OPEN_LABEL:
            state["label"] = _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()
            u.reg_write(UC_ARM64_REG_X0, 0x1000)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_READ:
            buf, ln = u.reg_read(UC_ARM64_REG_X1), u.reg_read(UC_ARM64_REG_X3)
            data = state["policy"][:ln]
            u.mem_write(buf, data + b"\x00" * (ln - len(data)))
            u.reg_write(UC_ARM64_REG_X0, ln)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_CLOSE:
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_CRC32:
            crc = u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            buf, ln = u.reg_read(UC_ARM64_REG_X1), u.reg_read(UC_ARM64_REG_X2) & 0xFFFFFFFF
            val = zlib.crc32(bytes(u.mem_read(buf, ln)), crc) & 0xFFFFFFFF
            u.reg_write(UC_ARM64_REG_X0, val)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_STRNCMP:
            a = _cstr(u, u.reg_read(UC_ARM64_REG_X0))
            b = _cstr(u, u.reg_read(UC_ARM64_REG_X1))
            n = u.reg_read(UC_ARM64_REG_X2)
            res = 0
            for i in range(min(n, max(len(a), len(b)))):
                ca = a[i] if i < len(a) else 0
                cb = b[i] if i < len(b) else 0
                if ca != cb:
                    res = -1 if ca < cb else 1
                    break
            u.reg_write(UC_ARM64_REG_X0, res & 0xFFFFFFFFFFFFFFFF)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_GUARD_ORIG_FN:
            u.reg_write(UC_ARM64_REG_X0, state["dl"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == cb_fn:
            buf = u.reg_read(UC_ARM64_REG_X1)
            ln = u.reg_read(UC_ARM64_REG_X2)
            state["out"] += bytes(u.mem_read(buf, ln)).decode("ascii", "replace")
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_DPUTC_ORIG:
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def run(part: str, flags: int, valid: bool, dl: int = 1) -> int:
        page = bytearray(encode_policy(flags=flags, active_slot=1, boot_ticket=0))
        if not valid:
            page[8] ^= 0xFF
        state["policy"] = bytes(page)
        state["dl"] = dl
        state["out"] = ""
        addr = SCRATCH + 0x100
        uc.mem_write(addr, part.encode() + b"\x00")
        uc.reg_write(UC_ARM64_REG_X0, addr)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + MX.BIN_GUARD_BODY, STACK - 0x1000, count=20000)
        return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    cases = [
        ("system", 0x300, True, 1, 1, "unrelated partition allowed", None),
        ("lk_a", 0x300, True, 1, 1, "work slot allowed", None),
        ("lk_b", 0x000, True, 1, 1, "fallback allowed when FALLBACK_RO clear", None),
        ("lk_b", 0x100, True, 1, 0, "fallback blocked when FALLBACK_RO set", None),
        ("preloader", 0x200, True, 1, 0, "preloader blocked when PRELOADER_RO set", None),
        ("preloader", 0x000, True, 1, 1, "preloader allowed when PRELOADER_RO clear", None),
        ("lk_b", 0x100, False, 1, 0, "corrupt POLICY -> fallback blocked (fail-closed)", None),
        ("system", 0x100, False, 1, 1, "corrupt POLICY -> unrelated allowed", None),
        ("system", 0x000, True, 0, 0, "stock get_dl_policy()==0 stays denied", None),
        ("n" * 80, 0x300, True, 1, 1, "long name truncated to 56 bytes", "[xg]A " + "n" * 56 + "\n"),
    ]
    for part, flags, valid, dl, expect, label, want in cases:
        got = run(part, flags, valid, dl)
        if got != expect:
            failures.append(f"guard: {label}: part={part} flags=0x{flags:X} -> {got} != {expect}")
        if want is None:
            want = f"[xg]{'A' if expect else 'D'} {part}\n"
        if state["out"] != want:
            failures.append(f"guard log: {label}: part={part} -> {state['out']!r} != {want!r}")
    print(f"[{'PASS' if not failures else 'FAIL'}] suite A: write guard ({len(cases)} cases, expdb log line each)")
    return failures


def _loader_emulation_masks() -> tuple[set[int], int | None, int | None]:
    """Locate loader instructions the emulator must intercept.

    Cache/TLB barriers (`dc`/`dsb`/`tlbi`/`ic`/`isb`) are not modelled by Unicorn,
    and `mrs xN, ttbr1_el1|tcr_el1` has no real value, so the suite substitutes the
    synthetic page tables.  The addresses are derived from the assembled blob so a
    loader edit can never silently shift them onto unrelated instructions.
    """
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    code = MX.build_loader("lk_a")
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    skip: set[int] = set()
    ttbr1_pc = None
    tcr_pc = None
    for ins in md.disasm(code, MX.ALIAS + MX.BIN_LOADER):
        mnem = ins.mnemonic
        if mnem in ("dc", "dsb", "tlbi", "ic", "isb"):
            skip.add(ins.address)
        elif mnem == "mrs" and ins.op_str == "x1, ttbr1_el1":
            skip.add(ins.address)
            ttbr1_pc = ins.address
        elif mnem == "mrs" and ins.op_str == "x2, tcr_el1":
            skip.add(ins.address)
            tcr_pc = ins.address
    return skip, ttbr1_pc, tcr_pc


# ---------------------------------------------------------------- suite B: loader
def suite_loader(payload: bytes) -> list[str]:
    failures: list[str] = []
    body = bytes.fromhex("00008052c0035fd6")          # mov w0,#0 ; ret
    sltx = pack_slot_module(body, entry_off=0)
    policy = encode_policy(flags=0x1, active_slot=1, boot_ticket=0)

    t1sz = 25
    l1_idx = (ARENA >> 30) & 0x1FF
    l2_idx = (ARENA >> 21) & 0x1FF
    l1 = bytearray(0x1000)
    l2 = bytearray(0x1000)
    l1_entry = PT_L2 | 0x3
    l2_entry = (ARENA & ~0x1FFFFF) | 0x1 | 0x400 | 0x300 | 0x38
    struct.pack_into("<Q", l1, l1_idx * 8, l1_entry)
    struct.pack_into("<Q", l2, l2_idx * 8, l2_entry)

    skip_pcs, ttbr1_pc, tcr_pc = _loader_emulation_masks()

    def run(slot: dict[int, bytes]):
        uc = _new_uc(payload)
        uc.mem_map(ARENA, 0x220000)
        uc.mem_map(PT_L1, 0x2000)
        uc.mem_write(PT_L1, bytes(l1))
        uc.mem_write(PT_L2, bytes(l2))
        st = {"vinit": 0, "memalign": None, "calls": []}

        def hook(u, address, size, _ud):
            if address == ALIAS + MX.BIN_VINIT_ORIG:
                st["vinit"] += 1
                u.reg_write(UC_ARM64_REG_X0, 0x5A5A)
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
            elif address == ALIAS + MX.BIN_BIO_OPEN_LABEL:
                label = _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()
                u.reg_write(UC_ARM64_REG_X0, 0x1000 if label == "lk_a" else 0)
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
            elif address == ALIAS + MX.BIN_BIO_READ:
                off = u.reg_read(UC_ARM64_REG_X2)
                ln = u.reg_read(UC_ARM64_REG_X3)
                buf = u.reg_read(UC_ARM64_REG_X1)
                data = slot.get(off, b"")[:ln]
                if data:
                    u.mem_write(buf, data + b"\x00" * (ln - len(data)))
                    u.reg_write(UC_ARM64_REG_X0, ln)
                else:
                    u.reg_write(UC_ARM64_REG_X0, 0)
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
            elif address == ALIAS + MX.BIN_BIO_CLOSE:
                u.reg_write(UC_ARM64_REG_X0, 0)
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
            elif address == ALIAS + MX.BIN_CRC32:
                crc = u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
                buf = u.reg_read(UC_ARM64_REG_X1)
                ln = u.reg_read(UC_ARM64_REG_X2) & 0xFFFFFFFF
                try:
                    raw = bytes(u.mem_read(buf, ln))
                except Exception as exc:  # noqa: BLE001 - report instead of crashing the run
                    failures.append(
                        f"loader: crc32 bad buf 0x{buf:X} len 0x{ln:X} "
                        f"lr=bin@0x{u.reg_read(UC_ARM64_REG_LR) - ALIAS:X} ({exc})")
                    u.reg_write(UC_ARM64_REG_X0, 0)
                    u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
                    return
                val = zlib.crc32(raw, crc) & 0xFFFFFFFF
                u.reg_write(UC_ARM64_REG_X0, val)
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
            elif address == ALIAS + MX.BIN_MEMALIGN:
                st["memalign"] = (u.reg_read(UC_ARM64_REG_X0), u.reg_read(UC_ARM64_REG_X1))
                u.reg_write(UC_ARM64_REG_X0, ARENA)
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
            elif address in skip_pcs:
                if address == ttbr1_pc:
                    u.reg_write(UC_ARM64_REG_X1, PT_L1)
                elif address == tcr_pc:
                    u.reg_write(UC_ARM64_REG_X2, t1sz << 16)
                u.reg_write(UC_ARM64_REG_PC, address + 4)
            elif address == ARENA:
                st["calls"].append((u.reg_read(UC_ARM64_REG_X0), u.reg_read(UC_ARM64_REG_X1),
                                    u.reg_read(UC_ARM64_REG_X2), u.reg_read(UC_ARM64_REG_X3)))
                u.reg_write(UC_ARM64_REG_X0, 0)
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        uc.hook_add(UC_HOOK_CODE, hook)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        # stale DRAM in the .bss *prebss* UI_STATE page (start.S only zeroes the L1 table)
        uc.mem_write(MX.VA_UI_STATE, b"\xa5" * 0x48)
        uc.emu_start(ALIAS + MX.BIN_LOADER, STACK - 0x1000, count=20000)
        ui = bytes(uc.mem_read(MX.VA_UI_STATE, 0x48))
        loaded = struct.unpack_from("<I", ui, 0)[0]
        flipped = struct.unpack_from("<Q", bytes(uc.mem_read(PT_L2, 0x1000)), l2_idx * 8)[0]
        return loaded, ui, flipped, st

    slot_ok = {MX.POLICY_OFF: policy, MX.SLTX_OFF: sltx, MX.SLTX_OFF + 32: sltx[32:]}
    loaded, ui, flipped, st = run(slot_ok)
    base, _ln, api_va, evt = (st["calls"] or [(0, 0, 0, 0)])[0]
    magic = struct.unpack_from("<Q", ui, MX.UI_MAGIC_OFF)[0]
    if not (loaded == 1 and st["vinit"] == 1 and st["memalign"] == (0x200000, 0x210000)
            and base == ARENA and evt == 1 and api_va == ALIAS + MX.BIN_API_TBL
            and flipped == ((l2_entry & 0xFF9FFFFFFFFFFFFF) | 0x80)
            and magic == MX.UI_STATE_MAGIC
            and ui[0x04:0x20] == b"\x00" * 0x1C):
        failures.append(
            f"loader: valid POLICY+SLTX mismatch loaded={loaded} vinit={st['vinit']} "
            f"memalign={st['memalign']} base=0x{base:X} evt={evt} api=0x{api_va:X} "
            f"l2=0x{flipped:X} magic=0x{magic:X}")

    loaded, _ui, _f, st = run({})
    if not (loaded == 2 and st["vinit"] == 1 and not st["calls"]):
        failures.append(f"loader: missing POLICY should disable (loaded={loaded})")

    pol_noexec = encode_policy(flags=0x0, active_slot=1, boot_ticket=0)
    loaded, _ui, _f, st = run({MX.POLICY_OFF: pol_noexec, MX.SLTX_OFF: sltx,
                               MX.SLTX_OFF + 32: sltx[32:]})
    if not (loaded == 2 and not st["calls"]):
        failures.append(f"loader: POLICY without SLOT_EXEC should disable (loaded={loaded})")

    bad = bytearray(sltx)
    bad[-1] ^= 0xFF
    loaded, _ui, _f, st = run({MX.POLICY_OFF: policy, MX.SLTX_OFF: bytes(bad[:32]),
                               MX.SLTX_OFF + 32: bytes(bad[32:])})
    if not (loaded == 2 and not st["calls"]):
        failures.append(f"loader: corrupt SLTX body should disable (loaded={loaded})")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite B: slot loader lifecycle (4 cases)")
    return failures



def _barrier_skips(code: bytes, base: int) -> set[int]:
    """Return addresses of cache/TLB barrier instructions in `code` (not modelled by Unicorn)."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    return {ins.address for ins in md.disasm(code, base)
            if ins.mnemonic in ("dc", "dsb", "tlbi", "ic", "isb")}


# ----------------------------------------------------------- suite D: oem stg1
def _mrs_masks(code: bytes, base: int) -> tuple[set[int], int | None, int | None]:
    """Locate barrier / TTBR1-TCR mrs instructions in an assembled blob."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    skips: set[int] = set()
    ttbr1_pc = tcr_pc = None
    for ins in md.disasm(code, base):
        if ins.mnemonic in ("dc", "dsb", "tlbi", "ic", "isb"):
            skips.add(ins.address)
        elif ins.mnemonic == "mrs" and ins.op_str == "x1, ttbr1_el1":
            skips.add(ins.address)
            ttbr1_pc = ins.address
        elif ins.mnemonic == "mrs" and ins.op_str == "x2, tcr_el1":
            skips.add(ins.address)
            tcr_pc = ins.address
    return skips, ttbr1_pc, tcr_pc


def suite_stg1(payload: bytes) -> list[str]:
    """oem stg1 registration + handler (STG1RUN staged blob execution)."""
    failures: list[str] = []
    blob = MX.build_stg1()
    skips, ttbr1_pc, tcr_pc = _mrs_masks(blob, ALIAS + MX.BIN_STG1)
    dl = SCRATCH + 0x1000
    log: list[tuple] = []
    state = {"blob_ret": 0, "code": b"", "copy_ok": False, "pte_exec": None}

    t1sz = 25
    l1_idx = (ARENA >> 30) & 0x1FF
    l2_idx = (ARENA >> 21) & 0x1FF
    l1 = bytearray(0x1000)
    l2 = bytearray(0x1000)
    l1_entry = PT_L2 | 0x3
    l2_entry = (ARENA & ~0x1FFFFF) | 0x1 | 0x400 | 0x300 | 0x38
    struct.pack_into("<Q", l1, l1_idx * 8, l1_entry)
    struct.pack_into("<Q", l2, l2_idx * 8, l2_entry)

    uc = _new_uc(payload)
    uc.mem_map(ARENA, 0x220000)
    uc.mem_map(PT_L1, 0x2000)
    uc.mem_write(PT_L1, bytes(l1))
    uc.mem_write(PT_L2, bytes(l2))

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_FASTBOOT_REG:
            log.append(("reg",
                        _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode(),
                        u.reg_read(UC_ARM64_REG_X1),
                        u.reg_read(UC_ARM64_REG_X2) & 0xFFFFFFFF,
                        u.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FASTBOOT_PUBLISH:
            log.append(("pub",
                        _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode(),
                        _cstr(u, u.reg_read(UC_ARM64_REG_X1)).decode()))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_OKAY:
            log.append(("okay", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FASTBOOT_FAIL:
            log.append(("fail", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_MEMALIGN:
            log.append(("memalign", u.reg_read(UC_ARM64_REG_X0), u.reg_read(UC_ARM64_REG_X1)))
            u.reg_write(UC_ARM64_REG_X0, ARENA)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FREE:
            log.append(("free", u.reg_read(UC_ARM64_REG_X0)))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address in skips:
            if address == ttbr1_pc:
                u.reg_write(UC_ARM64_REG_X1, PT_L1)
            elif address == tcr_pc:
                u.reg_write(UC_ARM64_REG_X2, t1sz << 16)
            u.reg_write(UC_ARM64_REG_PC, address + 4)
        elif address == ARENA:                     # staged code copy entry
            state["copy_ok"] = (bytes(u.mem_read(ARENA, len(state["code"])))
                                == state["code"])
            state["pte_exec"] = struct.unpack(
                "<Q", bytes(u.mem_read(PT_L2, 0x1000))[l2_idx * 8:l2_idx * 8 + 8])[0]
            log.append(("blob", u.reg_read(UC_ARM64_REG_X0) - ALIAS,
                        u.reg_read(UC_ARM64_REG_X1) - ARENA,
                        u.reg_read(UC_ARM64_REG_X2) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_X0, state["blob_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def call(entry_off: int, regs: dict[int, int]):
        for r, v in regs.items():
            uc.reg_write(r, v)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + entry_off, STACK - 0x1000, count=20000)

    # A) registration trampoline replays the stock call and adds both prefixes
    log.clear()
    uc.mem_write(SCRATCH, b"download:\x00")
    call(MX.BIN_STG1, {UC_ARM64_REG_X0: SCRATCH, UC_ARM64_REG_X1: 0x1111,
                       UC_ARM64_REG_X2: 1, UC_ARM64_REG_X3: 0})
    regs = [e for e in log if e[0] == "reg"]
    pubs = [e for e in log if e[0] == "pub"]
    entry_off = None
    if len(regs) != 5 or regs[0] != ("reg", "download:", 0x1111, 1, 0):
        failures.append(f"stg1: registration replay -> {regs}")
    else:
        if [r[1] for r in regs[1:]] != ["oem stg1", "stage:", "fetch:", "boot"]:
            failures.append(f"stg1: registered prefixes -> {[r[1] for r in regs[1:]]}")
        if regs[2][2] != ALIAS + MX.BIN_CMD_DOWNLOAD:
            failures.append(f"stg1: stage: handler 0x{regs[2][2]:X} != cmd_download")
        if regs[1][3:] != (1, 1):
            failures.append(f"stg1: oem stg1 must be (1, 1), got {regs[1][3:]}")
        if regs[3][2] != ALIAS + MX.BIN_FETCH:
            failures.append(f"stg1: fetch: handler 0x{regs[3][2]:X} != fetch_entry")
        if regs[4][2] != ALIAS + MX.BIN_FBOOT:
            failures.append(f"stg1: boot handler 0x{regs[4][2]:X} != fbboot_entry")
        if regs[4][3:] != (1, 1):
            failures.append(f"stg1: boot must be (1, 1), got {regs[4][3:]}")
        entry_off = regs[1][2] - ALIAS
    want_pubs = [("pub", "max-fetch-size", "0xfff"),
                 ("pub", "partition-size:expdb", f"{MX.EXPDB_PART_SIZE:x}")]
    if pubs != want_pubs:
        failures.append(f"stg1: published vars -> {pubs}")
    if entry_off is None:
        entry_off = MX.BIN_STG1 + 0x3C             # stg1_entry offset fallback

    good = MX.STG1_MAGIC + bytes.fromhex("00008052c0035fd6") + b"\x00" * 16

    def run(arg: bytes, blob_bytes: bytes, size: int | None = None, ret: int = 0):
        log.clear()
        uc.mem_write(PT_L2, bytes(l2))             # reset page table
        state["blob_ret"] = ret
        state["code"] = bytes(blob_bytes[8:]) if blob_bytes[:8] == MX.STG1_MAGIC else b""
        state["copy_ok"] = False
        state["pte_exec"] = None
        uc.mem_write(dl, blob_bytes + b"\x00" * max(0, 0x40 - len(blob_bytes)))
        uc.mem_write(SCRATCH, arg + b"\x00")
        call(entry_off, {UC_ARM64_REG_X0: SCRATCH, UC_ARM64_REG_X1: dl,
                         UC_ARM64_REG_X2: len(blob_bytes) if size is None else size})
        return list(log)

    ok_log = [("memalign", 0x200000, 0x200000),
              ("blob", MX.BIN_API_TBL, 0, len(good)),
              ("free", ARENA),
              ("okay", "LKF: stg1 ok")]

    cases = [
        ("positive run", run(b" r", good), ok_log),
        ("positive run (no leading space)", run(b"r", good), ok_log),
        ("bad magic", run(b" r", b"NOTMAGIC" + good[8:]),
         [("fail", "LKF: stg1 bad payload")]),
        ("short blob", run(b" r", MX.STG1_MAGIC + b"\x00" * 4),
         [("fail", "LKF: stg1 bad payload")]),
        ("bad subcommand", run(b" x", good), [("fail", "LKF: stg1 r")]),
        ("trailing junk", run(b" rx", good), [("fail", "LKF: stg1 r")]),
        ("blob errno != 0", run(b" r", good, ret=1),
         [("memalign", 0x200000, 0x200000),
          ("blob", MX.BIN_API_TBL, 0, len(good)),
          ("free", ARENA),
          ("fail", "LKF: stg1 bad payload")]),
    ]
    for label, got, want in cases:
        if got != want:
            failures.append(f"stg1: {label} -> {got} != {want}")
    if not state["copy_ok"]:
        failures.append("stg1: staged code copy into the arena is wrong")
    # the block must be RO+X while the blob runs, and restored afterwards
    want_exec = (l2_entry & 0xFF9FFFFFFFFFFFFF) | 0x80
    if state["pte_exec"] != want_exec:
        failures.append(f"stg1: PTE during exec 0x{state['pte_exec']:X} != 0x{want_exec:X}")
    pte_after = struct.unpack(
        "<Q", bytes(uc.mem_read(PT_L2, 0x1000))[l2_idx * 8:l2_idx * 8 + 8])[0]
    if pte_after != l2_entry:
        failures.append(f"stg1: PTE not restored: 0x{pte_after:X} != 0x{l2_entry:X}")

    # null arg behaves like a usage error
    log.clear()
    call(entry_off, {UC_ARM64_REG_X0: 0, UC_ARM64_REG_X1: dl, UC_ARM64_REG_X2: len(good)})
    if log != [("fail", "LKF: stg1 r")]:
        failures.append(f"stg1: null arg -> {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite D: oem stg1 registration + handler (8 cases)")
    return failures


# ------------------------------------------------------- suite C: event plumbing
def suite_events(payload: bytes) -> list[str]:
    failures: list[str] = []
    slot_entry = ARENA + 0x10
    log: list[tuple] = []

    uc = _new_uc(payload)
    uc.mem_map(ARENA, 0x2000)

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_DPUTC_ORIG:
            log.append(("dputc", u.reg_read(UC_ARM64_REG_X0) & 0xFF))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_SET_NONRST2:
            log.append(("nonrst2", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == SCRATCH + 0x1000:                    # slot dputc callback
            log.append(("cb", u.reg_read(UC_ARM64_REG_X0) & 0xFF,
                        u.reg_read(UC_ARM64_REG_X1) - MX.VA_UI_STATE,
                        u.reg_read(UC_ARM64_REG_X2) - ALIAS))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == slot_entry:
            log.append(("slot", u.reg_read(UC_ARM64_REG_X3), u.reg_read(UC_ARM64_REG_X4)))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def set_ui(loaded: int, cb: int = 0, magic: bool = True):
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, 0x00, loaded)
        struct.pack_into("<Q", ui, 0x20, ARENA)
        struct.pack_into("<Q", ui, 0x28, slot_entry)
        struct.pack_into("<I", ui, 0x30, 0x40)
        struct.pack_into("<Q", ui, 0x38, cb)
        if magic:
            struct.pack_into("<Q", ui, MX.UI_MAGIC_OFF, MX.UI_STATE_MAGIC)
        uc.mem_write(MX.VA_UI_STATE, bytes(ui))

    def call(entry: int, w0: int):
        uc.reg_write(UC_ARM64_REG_X0, w0)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + entry, STACK - 0x1000, count=2000)

    log.clear()
    set_ui(1, 0)
    call(MX.BIN_DPUTC, ord("A"))
    if log != [("dputc", ord("A"))]:
        failures.append(f"events: dputc without cb -> {log}")

    log.clear()
    set_ui(1, SCRATCH + 0x1000)
    call(MX.BIN_DPUTC, ord("B"))
    if log != [("dputc", ord("B")), ("cb", ord("B"), 0, MX.BIN_API_TBL)]:
        failures.append(f"events: dputc with cb -> {log}")

    log.clear()
    set_ui(1, 0)
    call(MX.BIN_RBTICKET, 2)
    if not (len(log) == 2 and log[0] == ("nonrst2", 2) and log[1][0] == "slot"
            and log[1][1] == 6):
        failures.append(f"events: reboot ticket (loaded=1) -> {log}")

    log.clear()
    set_ui(2, 0)
    call(MX.BIN_RBTICKET, 2)
    if log != [("nonrst2", 2)]:
        failures.append(f"events: reboot ticket (loaded=2) -> {log}")

    # warm-reboot hazard: the UI_STATE page is .bss *prebss* (not cleared by start.S),
    # so a stale page can carry loaded==1 and a junk dputc_cb.  The magic gate must
    # keep the dispatcher from blr'ing it (that was the silent BL33 halt -> 9 s WDT).
    log.clear()
    set_ui(1, SCRATCH + 0x1000, magic=False)
    call(MX.BIN_DPUTC, ord("C"))
    if log != [("dputc", ord("C"))]:
        failures.append(f"events: stale UI_STATE (no magic) must not call cb -> {log}")

    log.clear()
    set_ui(1, SCRATCH + 0x1000, magic=False)
    call(MX.BIN_RBTICKET, 2)
    if log != [("nonrst2", 2)]:
        failures.append(f"events: stale UI_STATE (no magic) ticket -> {log}")

    log.clear()
    set_ui(0, SCRATCH + 0x1000, magic=True)
    call(MX.BIN_DPUTC, ord("D"))
    if log != [("dputc", ord("D"))]:
        failures.append(f"events: loaded!=1 must not call cb -> {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite C: dputc + reboot ticket (7 cases)")
    return failures


# ---------------------------------------------------------- suite E: menu hooks
def suite_menu(payload: bytes) -> list[str]:
    """EVT_FASTBOOT_LOGO / EVT_FASTBOOT_TICK wiring on boot_menu_select."""
    failures: list[str] = []
    log: list[tuple] = []
    state = {"slot_ret": 0, "key_ret": 0}
    slot_entry = ARENA + 0x10

    uc = _new_uc(payload)
    uc.mem_map(ARENA, 0x2000)

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_UPDATE_MENU:
            log.append(("update_menu", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_DETECT_KEY:
            log.append(("detect_key", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_X0, state["key_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == slot_entry:
            log.append(("slot", u.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF,
                        u.reg_read(UC_ARM64_REG_X4) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_X0, state["slot_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def set_ui(loaded: int, magic: bool = True):
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, 0x00, loaded)
        struct.pack_into("<Q", ui, 0x20, ARENA)
        struct.pack_into("<Q", ui, 0x28, slot_entry)
        struct.pack_into("<I", ui, 0x30, 0x40)
        if magic:
            struct.pack_into("<Q", ui, MX.UI_MAGIC_OFF, MX.UI_STATE_MAGIC)
        uc.mem_write(MX.VA_UI_STATE, bytes(ui))

    def call(off: int, w0: int) -> int:
        uc.reg_write(UC_ARM64_REG_X0, w0)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + off, STACK - 0x1000, count=4000)
        return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    # logo entry, slot declines -> stock update_menu replayed
    log.clear(); state["slot_ret"] = 0; set_ui(1)
    call(MX.BIN_MENU + MX.MENU_LOGO_OFF, 0)
    if log != [("slot", 2, 0), ("update_menu", 0)]:
        failures.append(f"menu: logo decline -> {log}")

    # logo entry, slot claims -> stock menu skipped
    log.clear(); state["slot_ret"] = 1; set_ui(1)
    call(MX.BIN_MENU + MX.MENU_LOGO_OFF, 0)
    if log != [("slot", 2, 0)]:
        failures.append(f"menu: logo claim -> {log}")

    # tick entry (update_menu sites), slot claims
    log.clear(); state["slot_ret"] = 1; set_ui(1)
    call(MX.BIN_MENU + MX.MENU_TICK_OFF, 2)
    if log != [("slot", 3, 2)]:
        failures.append(f"menu: tick claim -> {log}")

    # tick entry, slot declines -> stock update_menu(sel) replayed
    log.clear(); state["slot_ret"] = 0; set_ui(1)
    call(MX.BIN_MENU + MX.MENU_TICK_OFF, 2)
    if log != [("slot", 3, 2), ("update_menu", 2)]:
        failures.append(f"menu: tick decline -> {log}")

    # key poll: tick (arg = 0x100 | key) then detect_key replay, return passthrough
    log.clear(); state["slot_ret"] = 1; state["key_ret"] = 1; set_ui(1)
    got = call(MX.BIN_MENU + MX.MENU_KEY_OFF, 3)
    if log != [("slot", 3, 0x103), ("detect_key", 3)] or got != 1:
        failures.append(f"menu: key poll -> {log} ret={got}")

    # slot disabled (loaded=2) -> pure stock behaviour
    log.clear(); state["slot_ret"] = 1; set_ui(2)
    call(MX.BIN_MENU + MX.MENU_LOGO_OFF, 0)
    if log != [("update_menu", 0)]:
        failures.append(f"menu: loaded=2 must skip slot -> {log}")

    # stale UI_STATE (no magic) -> pure stock behaviour
    log.clear(); state["slot_ret"] = 1; set_ui(1, magic=False)
    call(MX.BIN_MENU + MX.MENU_LOGO_OFF, 0)
    if log != [("update_menu", 0)]:
        failures.append(f"menu: bad magic must skip slot -> {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite E: boot menu logo/tick hooks (7 cases)")
    return failures


# ------------------------------------------------------- suite F: banner hook
def suite_banner(payload: bytes) -> list[str]:
    """EVT_BOOT_BANNER hook: replay the stock WDT kick, then dispatch event 4."""
    failures: list[str] = []
    log: list[tuple] = []
    state = {"kick_ret": 0x1234}
    slot_entry = ARENA + 0x10

    uc = _new_uc(payload)
    uc.mem_map(ARENA, 0x2000)

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_WDT_KICK:
            log.append(("kick", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_X0, state["kick_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == slot_entry:
            log.append(("slot", u.reg_read(UC_ARM64_REG_X3),
                        u.reg_read(UC_ARM64_REG_X4)))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def set_ui(loaded: int, magic: bool = True):
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, 0x00, loaded)
        struct.pack_into("<Q", ui, 0x20, ARENA)
        struct.pack_into("<Q", ui, 0x28, slot_entry)
        struct.pack_into("<I", ui, 0x30, 0x40)
        if magic:
            struct.pack_into("<Q", ui, MX.UI_MAGIC_OFF, MX.UI_STATE_MAGIC)
        uc.mem_write(MX.VA_UI_STATE, bytes(ui))

    dputc_code, _banner_off = MX.build_dputc_dispatch()
    hook_bin = MX.BIN_DPUTC + len(dputc_code)

    def call() -> int:
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + hook_bin, STACK - 0x1000, count=4000)
        return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    # slot active -> kick replayed, then EVT_BOOT_BANNER with arg 0
    log.clear()
    set_ui(1)
    ret = call()
    if log != [("kick", 0), ("slot", 4, 0)]:
        failures.append(f"banner: active slot -> {log}")
    if ret != state["kick_ret"]:
        failures.append(f"banner: kick return not preserved -> {ret:#x}")

    # slot disabled -> only the kick replay, no dispatch
    log.clear()
    set_ui(2)
    ret = call()
    if log != [("kick", 0)]:
        failures.append(f"banner: disabled slot must not dispatch -> {log}")
    if ret != state["kick_ret"]:
        failures.append(f"banner: disabled slot return -> {ret:#x}")

    # stale UI_STATE (no magic) -> kick only
    log.clear()
    set_ui(1, magic=False)
    call()
    if log != [("kick", 0)]:
        failures.append(f"banner: stale UI_STATE must not dispatch -> {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite F: EVT_BOOT_BANNER hook (3 cases)")
    return failures


# ------------------------------------------------------ suite G: fetch handler
def suite_fetch(payload: bytes) -> list[str]:
    """`fetch:<part>:0x<off>:0x<len>` readback: strict parse + DATA%08x + OKAY."""
    failures: list[str] = []
    log: list[tuple] = []
    state = {"read_len": None, "open_ok": True, "arena": SCRATCH + 0x2000}
    patt = bytes((i * 7 + 3) & 0xFF for i in range(0x4000))

    uc = _new_uc(payload)

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_BIO_OPEN_LABEL:
            name = _cstr(u, u.reg_read(UC_ARM64_REG_X0))
            log.append(("open", name))
            u.reg_write(UC_ARM64_REG_X0, SCRATCH + 0x800 if state["open_ok"] else 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_READ:
            buf = u.reg_read(UC_ARM64_REG_X1)
            off = u.reg_read(UC_ARM64_REG_X2)
            ln = u.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF
            want = state["read_len"] if state["read_len"] is not None else ln
            log.append(("read", off, ln))
            u.mem_write(buf, patt[:want] + b"\x00" * (ln - want))
            u.reg_write(UC_ARM64_REG_X0, want)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_CLOSE:
            log.append(("close",))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_MEMALIGN:
            ln = u.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF
            addr = state["arena"]
            state["arena"] += (ln + 0xFFF) & ~0xFFF
            log.append(("memalign", ln))
            u.reg_write(UC_ARM64_REG_X0, addr)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FREE:
            log.append(("free",))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_RESP_SEND:
            buf = u.reg_read(UC_ARM64_REG_X0)
            ln = u.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF
            log.append(("send", bytes(u.mem_read(buf, ln))))
            u.reg_write(UC_ARM64_REG_X0, ln)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_OKAY:
            log.append(("okay", _cstr(u, u.reg_read(UC_ARM64_REG_X0))))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FASTBOOT_FAIL:
            log.append(("fail", _cstr(u, u.reg_read(UC_ARM64_REG_X0))))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def run(arg: str, read_len: int | None = None, open_ok: bool = True):
        log.clear()
        state["read_len"] = read_len
        state["open_ok"] = open_ok
        addr = SCRATCH + 0x100
        uc.mem_write(addr, arg.encode() + b"\x00")
        uc.reg_write(UC_ARM64_REG_X0, addr)
        uc.reg_write(UC_ARM64_REG_X1, 0)
        uc.reg_write(UC_ARM64_REG_X2, 0)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + MX.BIN_FETCH, STACK - 0x1000, count=200000)

    # 1. smallest valid fetch: header, payload, okay
    run(" lk_a:0x0:0x10")
    if log != [("open", b"lk_a"), ("memalign", 0x20), ("read", 0, 0x10), ("close",),
               ("send", b"DATA00000010"), ("send", patt[:0x10]), ("free",),
               ("okay", b"LKF: fetch ok")]:
        failures.append(f"fetch basic -> {log}")

    # 2. max chunk length is accepted and announced with 8 hex digits
    run("lk_a:0x100:0xfff")
    if not any(e[0] == "send" and e[1] == b"DATA00000fff" for e in log):
        failures.append(f"fetch max chunk header -> {log}")
    if not any(e[0] == "send" and len(e[1]) == 0xfff for e in log):
        failures.append(f"fetch max chunk payload -> {log}")

    # 2b. a payload length that is a multiple of 512 must carry OKAY inline
    #     (otherwise the device's trailing ZLP is read as an empty response)
    run("lk_a:0x0:0x200")
    sends = [e[1] for e in log if e[0] == "send"]
    if sends != [b"DATA00000200", patt[:0x200] + b"OKAY"]:
        failures.append(f"fetch 512-multiple payload -> {sends}")
    if any(e[0] == "okay" for e in log):
        failures.append(f"fetch 512-multiple must inline OKAY -> {log}")
    st = struct.unpack("<I", bytes(uc.mem_read(ALIAS + 0xF2000 + 0xb8, 4)))[0]
    if st != 2:
        failures.append(f"fetch 512-multiple must mark state=2, got {st}")

    # 3. strict parse failures: no transfer may start (no send/raw/okay)
    bad_args = [
        "lk_a:0:0x10",                       # offset without 0x
        "lk_a:0x0:10",                       # length without 0x
        "lk_a:0X0:0x10",                     # uppercase 0X
        "lk_a:0x:0x10",                      # no digits
        ":0x0:0x10",                         # empty partition
        "lk_a:0x0:0x10 junk",                # trailing junk
        "lk_a:0x0",                          # missing length
        "lk_a:0x0:0x0",                      # zero length
        "lk_a:0x0:0x1000",                   # above max-fetch-size
        "lk_a:0x11111111111111111:0x10",     # 17 hex digits
        "lk!a:0x0:0x10",                     # illegal partition char
        "",                                  # empty arg
    ]
    for arg in bad_args:
        run(arg)
        if not log or log[-1][0] != "fail":
            failures.append(f"fetch {arg!r} must fail-closed -> {log}")
        if any(e[0] in ("send", "okay", "open") for e in log):
            failures.append(f"fetch {arg!r} started a transfer -> {log}")

    # 4. short read (offset/length past the partition end) fails and frees
    run("lk_a:0x0:0x20", read_len=8)
    if not any(e[0] == "fail" for e in log):
        failures.append(f"fetch short read must fail -> {log}")
    if not any(e[0] == "free" for e in log):
        failures.append(f"fetch short read must free the buffer -> {log}")
    if any(e[0] == "send" for e in log):
        failures.append(f"fetch short read must not announce DATA -> {log}")

    # 5. unknown partition (bio_open returns NULL)
    run("nope:0x0:0x10", open_ok=False)
    if not any(e == ("fail", b"LKF: fetch no part") for e in log):
        failures.append(f"fetch unknown partition -> {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite G: fetch readback handler "
          f"({1 + 1 + 1 + len(bad_args) + 2} cases)")
    return failures


def suite_fbboot(payload: bytes) -> list[str]:
    """`boot` forwarding stub: slot gate, EVT_FASTBOOT_BOOT(5), cmd_continue."""
    failures: list[str] = []
    log: list[tuple] = []
    state = {"slot_ret": 0}
    slot_entry = ARENA + 0x10
    dl = SCRATCH + 0x1000

    uc = _new_uc(payload)
    uc.mem_map(ARENA, 0x2000)

    def hook(u, address, size, _ud):
        if address == slot_entry:
            arg = u.reg_read(UC_ARM64_REG_X4)
            pair = struct.unpack("<QQ", bytes(u.mem_read(arg, 16)))
            log.append(("slot", u.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF,
                        u.reg_read(UC_ARM64_REG_X0) - ARENA,
                        u.reg_read(UC_ARM64_REG_X2) - ALIAS, pair))
            u.reg_write(UC_ARM64_REG_X0, state["slot_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_CMD_CONTINUE:
            log.append(("continue", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FASTBOOT_FAIL:
            log.append(("fail", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_OKAY:
            log.append(("okay", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def set_ui(loaded: int, magic: bool = True):
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, 0x00, loaded)
        struct.pack_into("<Q", ui, 0x20, ARENA)
        struct.pack_into("<Q", ui, 0x28, slot_entry)
        struct.pack_into("<I", ui, 0x30, 0x40)
        if magic:
            struct.pack_into("<Q", ui, MX.UI_MAGIC_OFF, MX.UI_STATE_MAGIC)
        uc.mem_write(MX.VA_UI_STATE, bytes(ui))

    def call(dl_base: int, dl_size: int) -> int:
        uc.reg_write(UC_ARM64_REG_X0, SCRATCH)          # arg (unused by the stub)
        uc.reg_write(UC_ARM64_REG_X1, dl_base)
        # dl_size is a C `unsigned int`: the caller leaves the upper half of x2
        # undefined, so set it to garbage here and require the stub to clear it.
        uc.reg_write(UC_ARM64_REG_X2, 0xDEAD000000000000 | dl_size)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + MX.BIN_FBOOT, STACK - 0x1000, count=4000)
        return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    # 1. slot claims -> EVT5 with the (dl_base, dl_size) pair, then cmd_continue
    log.clear(); state["slot_ret"] = 1; set_ui(1)
    call(dl, 0x12345)
    want_slot = ("slot", 5, 0, MX.BIN_API_TBL, (dl, 0x12345))
    if log != [want_slot, ("continue", 1)]:
        failures.append(f"boot: claim path -> {log}")

    # 2. slot declines -> fastboot_fail, stock boot flow never starts
    log.clear(); state["slot_ret"] = 0; set_ui(1)
    call(dl, 0x12345)
    if log != [("slot", 5, 0, MX.BIN_API_TBL, (dl, 0x12345)),
               ("fail", "LKF: boot bad image")]:
        failures.append(f"boot: decline path -> {log}")

    # 3. slot loader not committed (loaded=2) -> fail, no dispatch at all
    log.clear(); state["slot_ret"] = 1; set_ui(2)
    call(dl, 0x12345)
    if log != [("fail", "LKF: boot bad image")]:
        failures.append(f"boot: loaded=2 must not dispatch -> {log}")

    # 4. stale UI_STATE without the magic -> fail, no dispatch
    log.clear(); state["slot_ret"] = 1; set_ui(1, magic=False)
    call(dl, 0x12345)
    if log != [("fail", "LKF: boot bad image")]:
        failures.append(f"boot: bad magic must not dispatch -> {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite H: boot RAM staging stub (4 cases)")
    return failures


# ------------------------------------------------------ suite I: L0 fastboot gate
def suite_fbgate(payload: bytes) -> list[str]:
    """L0 forced-fastboot gate: mode passthrough, crash catch, POLICY channels."""
    failures: list[str] = []
    log: list[tuple] = []
    st = {
        "mode": 0, "reason": 0, "open_ok": True, "read_len": 32,
        "write_ret": 32, "exp_ok": 1, "exp_type": 0,
        "wdt_ok": 1, "wdt_status": 0, "policy": b"",
    }

    # static: the hooked call site must really be a `bl` to BIN_FBGATE
    want_hook = MX._enc_bl(MX.BIN_GET_BOOT_MODE_CALL, MX.BIN_FBGATE).hex()
    got_hook = payload[MX.BIN_GET_BOOT_MODE_CALL:
                       MX.BIN_GET_BOOT_MODE_CALL + 4].hex()
    if got_hook != want_hook:
        failures.append(f"gate: call site 0x{MX.BIN_GET_BOOT_MODE_CALL:X} is "
                        f"{got_hook}, want {want_hook}")
    if MX.BIN_FBGATE + 0x600 > MX.BIN_GUARD_LOG:
        failures.append("gate: cave A overlap with guard_log")

    uc = _new_uc(payload)

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_GET_BOOT_MODE:
            log.append(("mode",))
            u.reg_write(UC_ARM64_REG_X0, st["mode"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BOOT_REASON:
            log.append(("reason",))
            u.reg_write(UC_ARM64_REG_X0, st["reason"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_MBOOT_EXP_TYPE:
            out = u.reg_read(UC_ARM64_REG_X0)
            u.mem_write(out, struct.pack("<I", st["exp_type"]))
            log.append(("exp_type", st["exp_type"]))
            u.reg_write(UC_ARM64_REG_X0, st["exp_ok"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_MBOOT_WDT_STATUS:
            out = u.reg_read(UC_ARM64_REG_X0)
            u.mem_write(out, struct.pack("<I", st["wdt_status"]))
            log.append(("wdt_status", st["wdt_status"]))
            u.reg_write(UC_ARM64_REG_X0, st["wdt_ok"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_OPEN_LABEL:
            log.append(("open", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_X0, 0x42 if st["open_ok"] else 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_READ:
            dev = u.reg_read(UC_ARM64_REG_X0)
            buf = u.reg_read(UC_ARM64_REG_X1)
            off = u.reg_read(UC_ARM64_REG_X2)
            ln = u.reg_read(UC_ARM64_REG_X3)
            n = min(ln, st["read_len"])
            u.mem_write(buf, st["policy"][:n] + b"\x00" * (ln - n))
            log.append(("read", dev, off, ln, n))
            u.reg_write(UC_ARM64_REG_X0, n)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_WRITE:
            dev = u.reg_read(UC_ARM64_REG_X0)
            buf = u.reg_read(UC_ARM64_REG_X1)
            off = u.reg_read(UC_ARM64_REG_X2)
            ln = u.reg_read(UC_ARM64_REG_X3)
            page = bytes(u.mem_read(buf, ln))
            st["written"] = (dev, off, ln, page)
            log.append(("write", dev, off, ln))
            u.reg_write(UC_ARM64_REG_X0, st["write_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_BIO_CLOSE:
            log.append(("close", u.reg_read(UC_ARM64_REG_X0)))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_CRC32:
            init = u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            buf = u.reg_read(UC_ARM64_REG_X1)
            ln = u.reg_read(UC_ARM64_REG_X2)
            data = bytes(u.mem_read(buf, ln))
            u.reg_write(UC_ARM64_REG_X0, zlib.crc32(data, init) & 0xFFFFFFFF)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def call() -> tuple[int, int]:
        uc.mem_write(ALIAS + MX.BIN_G_BOOT_MODE, b"\x00")
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + MX.BIN_FBGATE, STACK - 0x1000, count=4000)
        return (uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                uc.mem_read(ALIAS + MX.BIN_G_BOOT_MODE, 1)[0])

    # 1. explicit fastboot mode -> passthrough, nothing read
    log.clear(); st.update(mode=0x63, reason=0, open_ok=True)
    if call() != (0x63, 0) or log != [("mode",)]:
        failures.append(f"gate: mode 0x63 -> {call()} {log}")

    # 2. stock non-normal modes are never overridden (META/FACTORY/RECOVERY/KPOC,
    #    and every boot_menu_select() pick)
    log.clear()
    for m in (1, 2, 4, 7, 8, 0x21):
        st.update(mode=m, reason=8)
        rc = call()
        if rc != (m, 0) or log != [("mode",)]:
            failures.append(f"gate: mode {m} must pass through -> {rc} {log}")
            break
        log.clear()

    # 3. NORMAL_BOOT + hardware crash reasons -> fastboot (no POLICY read)
    for rs in (3, 9, 10, 33):
        log.clear(); st.update(mode=0, reason=rs)
        if call() != (0x63, 0x63) or ("open", "lk_a") in log:
            failures.append(f"gate: boot reason {rs} -> {call()} {log}")
            break

    # 4. reason 4 counts only with a non-zero exp_type / wdt_status
    log.clear(); st.update(mode=0, reason=4, exp_ok=1, exp_type=0x70000000,
                           wdt_ok=1, wdt_status=0)
    if call() != (0x63, 0x63) or ("reason",) not in log:
        failures.append(f"gate: reason 4 + exp_type -> {call()} {log}")
    log.clear(); st.update(mode=0, reason=4, exp_ok=1, exp_type=0,
                           wdt_ok=1, wdt_status=0x10)
    if call() != (0x63, 0x63):
        failures.append(f"gate: reason 4 + wdt_status -> {call()} {log}")
    # 4-bis: plain software reboot (both zero) falls through to POLICY
    log.clear(); st.update(mode=0, reason=4, exp_ok=1, exp_type=0,
                           wdt_ok=1, wdt_status=0,
                           policy=encode_policy(flags=0x2, boot_ticket=0))
    if call() != (0, 0) or ("open", "lk_a") not in log:
        failures.append(f"gate: reason 4 clean must reach POLICY -> {call()} {log}")
    # un-initialised mboot params (getter returns 0) must not force fastboot
    log.clear(); st.update(mode=0, reason=4, exp_ok=0, exp_type=0x70000000,
                           wdt_ok=0, wdt_status=0x10)
    if call() != (0, 0):
        failures.append(f"gate: reason 4 with un-inited mboot -> {call()} {log}")

    # 5. fail-closed POLICY paths
    log.clear(); st.update(mode=0, reason=1, open_ok=False)
    if call() != (0x63, 0x63):
        failures.append(f"gate: work slot open fail -> {call()}")
    good = encode_policy(flags=0x2, boot_ticket=0)
    log.clear(); st.update(open_ok=True, read_len=16, policy=good + b"\x00" * 16)
    rc = call()
    if rc != (0x63, 0x63) or ("close", 0x42) not in log:
        failures.append(f"gate: short POLICY read -> {rc} {log}")
    st.update(read_len=32)
    for label, blob in (
        ("magic", b"XXXX" + good[4:]),
        ("version", good[:4] + struct.pack("<I", 2) + good[8:]),
        ("crc", good[:0x1C] + struct.pack("<I", 0xDEADBEEF)),
    ):
        log.clear(); st.update(policy=blob)
        rc = call()
        if rc != (0x63, 0x63):
            failures.append(f"gate: bad POLICY {label} -> {rc}")
    # valid POLICY, no ticket, AUTO_BOOT clear -> fastboot
    log.clear(); st.update(policy=encode_policy(flags=0x301, boot_ticket=0))
    if call() != (0x63, 0x63):
        failures.append(f"gate: no ticket + no AUTO_BOOT -> {call()}")

    # 6. Channel A: ticket consumed, page written back with a fresh CRC32
    log.clear(); st.update(policy=encode_policy(flags=0x2, boot_ticket=5),
                           write_ret=32)
    rc = call()
    dev, off, ln, page = st.get("written", (0, 0, 0, b""))
    if rc != (0, 0) or off != MX.POLICY_OFF or ln != 32:
        failures.append(f"gate: ticket=5 -> {rc} write=({off:#x},{ln})")
    elif page != encode_policy(flags=0x2, boot_ticket=4):
        failures.append(f"gate: ticket page not persisted: {page.hex()}")
    elif ("close", 0x42) not in log:
        failures.append("gate: ticket path must close the work slot")
    st.update(write_ret=32)
    # last ticket still boots, and boots to 0
    log.clear(); st.update(policy=encode_policy(flags=0x301, boot_ticket=1))
    rc = call()
    if rc != (0, 0) or st.get("written", (0, 0, 0, b""))[3] != \
            encode_policy(flags=0x301, boot_ticket=0):
        failures.append(f"gate: ticket=1 -> {rc} {st.get('written')}")

    # 7. a ticket that cannot be torn -> fastboot (never boot what we cannot mark)
    log.clear(); st.update(policy=encode_policy(flags=0x2, boot_ticket=5),
                           write_ret=16)
    if call() != (0x63, 0x63):
        failures.append(f"gate: short ticket write -> {call()}")
    st.update(write_ret=32)

    # 8. Channel B: AUTO_BOOT with no ticket -> boot, nothing written
    log.clear(); st.update(policy=encode_policy(flags=0x302, boot_ticket=0))
    st["written"] = None
    rc = call()
    if rc != (0, 0) or st["written"] is not None:
        failures.append(f"gate: AUTO_BOOT -> {rc} written={st['written']}")

    # 9. the work-slot label and the POLICY offset/len the gate actually asks for
    if ("read", 0x42, MX.POLICY_OFF, 32, 32) not in log:
        failures.append(f"gate: POLICY read args wrong: {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite I: L0 forced-fastboot "
          f"gate (27 cases)")
    return failures


# -------------------------------------------------- suite J: `oem stg1 remote`
def suite_remote(payload: bytes) -> list[str]:
    """`oem stg1 remote 0x<hex>`: strict parse + EVT_REMOTE_CMD(7) dispatch."""
    failures: list[str] = []
    log: list[tuple] = []
    slot_entry = ARENA + 0x10
    st = {"slot_ret": 1, "loaded": 1}

    uc = _new_uc(payload)
    uc.mem_map(ARENA, 0x2000)

    def hook(u, address, size, _ud):
        if address == slot_entry:
            log.append(("slot", u.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF,
                        u.reg_read(UC_ARM64_REG_X4) & 0xFFFFFFFF,
                        u.reg_read(UC_ARM64_REG_X2) - ALIAS))
            u.reg_write(UC_ARM64_REG_X0, st["slot_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_OKAY:
            log.append(("okay", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FASTBOOT_FAIL:
            log.append(("fail", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_INFO:
            log.append(("info", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_MEMALIGN:
            log.append(("memalign",))
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FASTBOOT_REG:
            name = _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()
            if name == "oem stg1":
                st["entry"] = u.reg_read(UC_ARM64_REG_X1) - ALIAS
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_FASTBOOT_PUBLISH:
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    # derive the handler entry from the registration trampoline (never hardcode)
    uc.mem_write(SCRATCH, b"download:\x00")
    uc.reg_write(UC_ARM64_REG_X0, SCRATCH)
    uc.reg_write(UC_ARM64_REG_X1, 0x1111)
    uc.reg_write(UC_ARM64_REG_X2, 1)
    uc.reg_write(UC_ARM64_REG_X3, 0)
    uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
    uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
    uc.emu_start(ALIAS + MX.BIN_STG1, STACK - 0x1000, count=2000)
    log.clear()
    if "entry" not in st:
        failures.append("remote: could not derive the `oem stg1` handler")
        print(f"[FAIL] suite J: oem stg1 remote (setup)")
        return failures

    def set_ui(loaded: int, magic: bool = True):
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, 0x00, loaded)
        struct.pack_into("<Q", ui, 0x20, ARENA)
        struct.pack_into("<Q", ui, 0x28, slot_entry)
        struct.pack_into("<I", ui, 0x30, 0x40)
        if magic:
            struct.pack_into("<Q", ui, MX.UI_MAGIC_OFF, MX.UI_STATE_MAGIC)
        uc.mem_write(MX.VA_UI_STATE, bytes(ui))

    argbuf = SCRATCH + 0x2000

    def call_stg1(arg: bytes) -> None:
        uc.mem_write(argbuf, arg + b"\x00")
        uc.reg_write(UC_ARM64_REG_X0, argbuf)     # arg string
        uc.reg_write(UC_ARM64_REG_X1, 0)          # no staged payload
        uc.reg_write(UC_ARM64_REG_X2, 0)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + st["entry"], STACK - 0x1000, count=4000)

    # 1. PING -> EVT 7 with the parsed value, slot non-zero -> okay
    log.clear(); set_ui(1); st["slot_ret"] = 1
    call_stg1(b" remote 0x1")
    if log != [("slot", 7, 1, MX.BIN_API_TBL), ("okay", "LKF: rcmd ok")]:
        failures.append(f"remote: ping -> {log}")

    # 2. STATUS and an expdb page keep the full u32 (incl. high bits / 0xffffffff)
    for val, txt in ((3, b" remote 0x3"), (0x100, b" remote 0x100"),
                     (0xFFFF, b" remote 0xFFFF"), (0x7FFFFFFF, b"remote 0X7fffffff"),
                     (0xFFFFFFFF, b" remote 0xffffffff   ")):
        log.clear(); st["slot_ret"] = 1
        call_stg1(txt)
        if log != [("slot", 7, val, MX.BIN_API_TBL), ("okay", "LKF: rcmd ok")]:
            failures.append(f"remote: {txt!r} -> {log}")

    # 3. the slot declining (or no slot loaded) is fail-closed with its own text
    log.clear(); st["slot_ret"] = 0
    call_stg1(b" remote 0x2")
    if log != [("slot", 7, 2, MX.BIN_API_TBL), ("fail", "LKF: rcmd declined")]:
        failures.append(f"remote: declined -> {log}")
    log.clear(); set_ui(2); st["slot_ret"] = 1
    call_stg1(b" remote 0x1")
    if log != [("fail", "LKF: rcmd declined")]:
        failures.append(f"remote: slot not loaded -> {log}")
    log.clear(); set_ui(1, magic=False)
    call_stg1(b" remote 0x1")
    if log != [("fail", "LKF: rcmd declined")]:
        failures.append(f"remote: stale UI_STATE -> {log}")
    set_ui(1)

    # 4. strict parse: every one of these must fail without dispatching
    bad = [
        b" remote",                     # no value at all
        b" remote ",                    # trailing space only
        b" remote 1",                   # missing 0x prefix
        b" remote 0x",                  # no digits
        b" remote 0x123456789",         # 9 digits would overflow u32
        b" remote 0x1z",                # non-hex tail
        b" remote 0x1 2",               # junk after a space
        b" remotex0x1",                 # no separating space
        b" rem 0x1",                    # truncated keyword
        b" remote 0x1\t",              # tab is not a trailing space
    ]
    for arg in bad:
        log.clear(); st["slot_ret"] = 1
        call_stg1(arg)
        if log != [("fail", "LKF: stg1 remote 0x<hex>")]:
            failures.append(f"remote: bad arg {arg!r} -> {log}")

    # 5. the payload path is untouched: bare `r` still parses as stage-and-run
    log.clear()
    call_stg1(b" r")
    if any(entry[0] == "slot" for entry in log) or \
            log != [("fail", "LKF: stg1 bad payload")]:
        failures.append(f"remote: bare r must stay the payload path -> {log}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite J: oem stg1 remote "
          f"(19 cases)")
    return failures


# ----------------------------------------------------- suite K: panic takeover
def suite_panic(payload: bytes) -> list[str]:
    """L1 panic takeover: `_panic` -> marker + NONRST2 fastboot + SW reset."""
    failures: list[str] = []
    log: list[tuple] = []

    # static: the hooked call site inside `_panic` must point at our trap, and
    # the trap must not overlap the remote blob that sits before it.
    want = MX._enc_bl(MX.BIN_PANIC_HALT_CALL, MX.BIN_PANIC_TRAP).hex()
    got = payload[MX.BIN_PANIC_HALT_CALL:MX.BIN_PANIC_HALT_CALL + 4].hex()
    if got != want:
        failures.append(f"panic: call site 0x{MX.BIN_PANIC_HALT_CALL:X} is {got}, "
                        f"want {want}")
    if MX.BIN_REMOTE + 0x200 > MX.BIN_PANIC_TRAP:
        failures.append("panic: trap overlaps the remote blob")

    uc = _new_uc(payload)

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_DEBUG_WRITE:
            buf = u.reg_read(UC_ARM64_REG_X1)
            ln = u.reg_read(UC_ARM64_REG_X2)
            log.append(("dbg", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                        bytes(u.mem_read(buf, ln)).decode()))
            u.reg_write(UC_ARM64_REG_X0, ln)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_SET_NONRST2:
            log.append(("nonrst2", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_MTK_HALT:
            log.append(("halt", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                        u.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF))
            u.emu_stop()                      # a real platform_halt never returns

    uc.hook_add(UC_HOOK_CODE, hook)

    uc.reg_write(UC_ARM64_REG_X0, 0)          # HALT_ACTION_HALT (as _panic set it)
    uc.reg_write(UC_ARM64_REG_X1, 9)          # HALT_REASON_SW_PANIC
    uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
    uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
    uc.emu_start(ALIAS + MX.BIN_PANIC_TRAP, STACK - 0x1000, count=4000)

    want_log = [
        ("nonrst2", MX.MTK_WDT_NONRST2_BOOT_BOOTLOADER),
        ("halt", MX.HALT_ACTION_REBOOT, MX.HALT_REASON_SW_RESET),
    ]
    if log != want_log:
        failures.append(f"panic: takeover sequence -> {log}")

    # the trap must be lock-free: no printf / __debug_stdio_write call, because a
    # panic can interrupt code holding that lock
    if any(e[0] == "dbg" for e in log):
        failures.append("panic: trap must not log from a panic context")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite K: panic takeover "
          f"(2 cases)")
    return failures


# ------------------------------------------------ suite L: Orange delay hook
def suite_orange(payload: bytes) -> list[str]:
    """L2 Orange-State delay: POLICY SLOT_EXEC -> 0.3 s, otherwise stock 5 s."""
    failures: list[str] = []
    log: list[tuple] = []
    st = {"flags": 0x301}

    want = MX._enc_bl(MX.BIN_ORANGE_DELAY_CALL, MX.BIN_ORANGE_DELAY).hex()
    got = payload[MX.BIN_ORANGE_DELAY_CALL:MX.BIN_ORANGE_DELAY_CALL + 4].hex()
    if got != want:
        failures.append(f"orange: call site 0x{MX.BIN_ORANGE_DELAY_CALL:X} is "
                        f"{got}, want {want}")
    if MX.BIN_ORANGE_DELAY + 0x100 > 0x87000:
        failures.append("orange: hook leaves the cave C tail")
    # BOTH warning screens must be hooked (state==2 at 0x5173C, state 1/3 at 0x515B0)
    for site in (MX.BIN_ORANGE_DELAY_CALL, MX.BIN_ORANGE_DELAY_CALL2):
        w = MX._enc_bl(site, MX.BIN_ORANGE_DELAY).hex()
        g = payload[site:site + 4].hex()
        if g != w:
            failures.append(f"orange: call site 0x{site:X} is {g}, want {w}")

    uc = _new_uc(payload)

    def hook(u, address, size, _ud):
        if address == ALIAS + MX.BIN_GUARD_POL:
            log.append(("policy", _cstr(u, u.reg_read(UC_ARM64_REG_X0)).decode()))
            u.reg_write(UC_ARM64_REG_X0, st["flags"] & 0xFFFFFFFFFFFFFFFF)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_SPIN:
            log.append(("spin", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)

    def call(stock_us: int) -> list[tuple]:
        log.clear()
        uc.reg_write(UC_ARM64_REG_X0, stock_us)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(ALIAS + MX.BIN_ORANGE_DELAY, STACK - 0x1000, count=4000)
        return list(log)

    stock = 0x4C4B40                      # what the warning function loads

    # 1. POLICY valid + FLAG_SLOT_EXEC -> short delay, work slot label used
    st["flags"] = 0x301
    if call(stock) != [("policy", "lk_a"), ("spin", MX.ORANGE_SHORT_US)]:
        failures.append(f"orange: SLOT_EXEC -> {log}")

    # 2. POLICY valid but slot exec off -> stock 5 s
    st["flags"] = 0x300
    if call(stock) != [("policy", "lk_a"), ("spin", stock)]:
        failures.append(f"orange: no SLOT_EXEC -> {log}")

    # 3. POLICY invalid (-1) -> stock 5 s (fail-closed: keep the long delay)
    st["flags"] = 0xFFFFFFFFFFFFFFFF
    if call(stock) != [("policy", "lk_a"), ("spin", stock)]:
        failures.append(f"orange: invalid POLICY -> {log}")

    # 4. the short delay must really be shorter than stock, and nonzero
    if not (0 < MX.ORANGE_SHORT_US < stock):
        failures.append(f"orange: ORANGE_SHORT_US {MX.ORANGE_SHORT_US} out of range")

    # 5. `fastboot reboot` ticket dispatch: EVT 6 before the stock platform_halt
    uc2 = _new_uc(payload)
    log2: list[tuple] = []
    slot_entry = ARENA + 0x10
    st2 = {"slot_ret": 1, "loaded": 1}

    def hook2(u, address, size, _ud):
        if address == slot_entry:
            log2.append(("slot", u.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF,
                         u.reg_read(UC_ARM64_REG_X4) & 0xFFFFFFFF))
            u.reg_write(UC_ARM64_REG_X0, st2["slot_ret"])
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        elif address == ALIAS + MX.BIN_MTK_HALT:
            log2.append(("halt", u.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
                         u.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF))
            u.emu_stop()

    uc2.mem_map(ARENA, 0x2000)
    uc2.hook_add(UC_HOOK_CODE, hook2)

    def set_ui(loaded: int, magic: bool = True):
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, 0x00, loaded)
        struct.pack_into("<Q", ui, 0x20, ARENA)
        struct.pack_into("<Q", ui, 0x28, slot_entry)
        struct.pack_into("<I", ui, 0x30, 0x40)
        if magic:
            struct.pack_into("<Q", ui, MX.UI_MAGIC_OFF, MX.UI_STATE_MAGIC)
        uc2.mem_write(MX.VA_UI_STATE, bytes(ui))

    def call_reboot() -> list[tuple]:
        log2.clear()
        uc2.reg_write(UC_ARM64_REG_X0, 1)          # HALT_ACTION_REBOOT
        uc2.reg_write(UC_ARM64_REG_X1, 1)          # HALT_REASON_POR
        uc2.reg_write(UC_ARM64_REG_SP, STACK - 0x100)
        uc2.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc2.emu_start(ALIAS + MX.BIN_RBTICKET2, STACK - 0x1000, count=4000)
        return list(log2)

    st2["slot_ret"] = 1
    set_ui(1)
    if call_reboot() != [("slot", 6, 0), ("halt", 1, 1)]:
        failures.append(f"rbticket2: slot path -> {log2}")

    set_ui(2)                                     # slot not loaded: still resets
    if call_reboot() != [("halt", 1, 1)]:
        failures.append(f"rbticket2: loaded=2 -> {log2}")

    set_ui(1, magic=False)                        # stale UI_STATE: still resets
    if call_reboot() != [("halt", 1, 1)]:
        failures.append(f"rbticket2: stale UI_STATE -> {log2}")

    # the call site must really be our trampoline
    want2 = MX._enc_bl(MX.BIN_RBTICKET2_CALL, MX.BIN_RBTICKET2).hex()
    got2 = payload[MX.BIN_RBTICKET2_CALL:MX.BIN_RBTICKET2_CALL + 4].hex()
    if got2 != want2:
        failures.append(f"rbticket2: call site 0x{MX.BIN_RBTICKET2_CALL:X} is "
                        f"{got2}, want {want2}")

    print(f"[{'PASS' if not failures else 'FAIL'}] suite L: Orange-State delay "
          f"+ reboot ticket hook (8 cases)")
    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="xaga mirror offline emulation checks")
    ap.add_argument("--img", default=os.environ.get("LK_FORGE_XAGA_IMG", ""),
                    help="xaga base image (default: $LK_FORGE_XAGA_IMG)")
    a = ap.parse_args(argv)
    if not a.img or not Path(a.img).is_file():
        print("SKIP: no xaga base image (pass --img or set LK_FORGE_XAGA_IMG)")
        return 0
    payload = load_patched_payload(Path(a.img))
    failures = (suite_guard(payload) + suite_loader(payload)
                + suite_events(payload) + suite_stg1(payload)
                + suite_menu(payload) + suite_banner(payload)
                + suite_fetch(payload) + suite_fbboot(payload)
                + suite_fbgate(payload) + suite_remote(payload)
                + suite_panic(payload) + suite_orange(payload))
    if failures:
        for f in failures:
            print("  FAIL:", f)
        print(f"RESULT: FAIL ({len(failures)} issue(s))")
        return 1
    print("RESULT: PASS (xaga mirror: guard 10 + loader 4 + events 7 + stg1 8 "
          "+ menu 7 + banner 3 + fetch 17 + boot 4 + gate 27 + remote 19 "
          "+ panic 2 + orange 8)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

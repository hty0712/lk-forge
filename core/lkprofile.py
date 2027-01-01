#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/lkprofile.py -- Self-contained MTK ARM64 LK reader, candidate scanner, validator & scaffolder.

Strictly read-only when inspecting stock LK images:
  - Parses standard MTK subimage container headers (magic 0x58881688, 512 B part headers).
  - Decodes AArch64 PC-relative references (b/bl/b.cond/cbz/cbnz/tbz/tbnz/adr/adrp+add/ldr-lit).
  - Scans read-only L1 API and fastboot hook candidates using generic code/string shapes.
  - Enforces multi-hit = UNKNOWN discipline (never silently picks the first candidate).
  - Validates merged profiles fail-closed (missing/UNKNOWN required symbols, unverified caves).
  - Renders clean three-tier device.toml + fw/<ver>.toml scaffolds with zero device remnants.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.fbui_pro_parts.symbols import REQUIRED_FBUI_PRO_SYMBOLS
from core.m3_payloads import REQUIRED_SLOTRUN_SYMS, REQUIRED_SLOTWRITE_SYMS
from core.slot_policy import SlotPolicyError, validate_pair
from core.slot_ui import DEFAULT_BACKEND as DEFAULT_SLOT_UI_BACKEND

MTK_PART_MAGIC = 0x58881688
MTK_PART_HDR_SIZE = 0x200
MTK_PART_HDR_FMT = "<II32sIIIIIIIIII"
DEFAULT_ALIAS_BASE = 0xFFFF000080000000

# AArch64 opcodes / masks
INSN_RET = 0xD65F03C0
INSN_NOP = 0xD503201F
MOV_REG_X, MOV_REG_W = 0xAA0003E0, 0x2A0003E0
LDR_X, LDR_W = 0xF9400000, 0xB9400000
CMP_X, CMP_W = 0xEB00001F, 0x7100001F
INSN_BR, INSN_BLR = 0xD61F0000, 0xD63F0000

BIO_READ_SLOT = 0x68
BIO_WRITE_SLOT = 0x78
BIO_CLOSE_SLOT = 0x98
DL_BUF_OFF, DL_LEN_OFF = 0xD0, 0x140
EFUSE_IDX = 0xDB
EFUSE_WINDOW = 9

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

CORE_REQUIRED_SYMS: tuple[str, ...] = tuple(
    sorted(set(REQUIRED_SLOTWRITE_SYMS) | set(REQUIRED_SLOTRUN_SYMS))
)
FBUI_PRO_EXTRA_SYMS: tuple[str, ...] = tuple(
    sorted(set(REQUIRED_FBUI_PRO_SYMBOLS) - set(CORE_REQUIRED_SYMS))
)
REQUIRED_BUILD_SYMS: tuple[str, ...] = tuple(
    sorted(set(CORE_REQUIRED_SYMS) | set(FBUI_PRO_EXTRA_SYMS))
)

# Canonical ordered symbol catalog used when scaffolding a blank firmware profile (all UNKNOWN).
SCAFFOLD_SYMBOLS: tuple[tuple[str, str, str, bool], ...] = (
    ("okay", "func", "xref:'OKAY'", True),
    ("fail", "func", "xref:'FAIL'", True),
    ("info", "func", "xref:'INFO%s'", True),
    ("bio_open", "func", "list-walk+strcmp+refcount", True),
    ("bio_open_label", "func", "list-walk+strcmp+refcount[null-guarded key]", True),
    ("bio_read", "func", "ldr xR,[x0,#0x68]; br xR", True),
    ("bio_write", "func", "ldr xR,[x0,#0x78]; br xR", True),
    ("bio_close", "func", "atomic dec-triad + ops[0x98] blr + no unlink", True),
    ("memalign", "func", "list-guarded wrapper that swaps argv(p0,p1)", True),
    ("free", "func", "1-instr thunk -> fn(cbz x0; ldp ..,[x0,#-imm])", True),
    ("fb_state", "global", "ldr w,[page,#0xa0]; cmp w,#1", True),
    ("fb_ctx", "global", "slot #0xb8 -> >=2 vtable offsets dispatched by blr", True),
    ("dl_base", "global", "pair: ldr x,[base,#0xd0] + ldr w,[base,#0x140]", True),
    ("dl_size", "global", "pair: ldr x,[base,#0xd0] + ldr w,[base,#0x140]", True),
    ("dl_max", "global", "pair: str w,[base,#0xd8] next to dl_base store", True),
    ("cmd_flash", "func", "register-table arg pair: 'flash:' + NUL, handler fn", True),
    ("cmd_erase", "func", "register-table arg pair: 'erase:' + NUL, handler fn", True),
    ("gd_ptr", "global", "manual: g_gd global descriptor pointer", False),
    ("fbbase_ptr", "global", "manual: g_fb_base framebuffer pointer", False),
    ("disp_update", "func", "manual: mt_disp_update(x, y, w, h)", False),
    ("varlist_ptr", "global", "manual: fastboot varlist head pointer", False),
    ("key_pressed", "func", "manual: mtk_detect_key(code)", False),
    ("pwr_seq_ptr", "global", "manual: power key sequence counter", False),
    ("log_hdr_ptr", "global", "manual: LK ring log header", False),
    ("log_buf_ptr", "global", "manual: LK ring log buffer", False),
    ("boot_reason_ptr", "global", "manual: LK boot_reason global", False),
    ("rc_base", "global", "manual: ram_console base VA (re-verify wdt_status/exp_type offsets)", False),
    ("mtk_halt", "func", "manual: mtk_arch_reset / halt", False),
    ("set_nonrst2", "func", "manual: set_nonrst2(mode)", False),
    ("current_time", "func", "manual: current_time() ms tick", False),
    ("mblock_alloc", "func", "manual: mblock_alloc (Mode 3 / fastboot boot)", False),
    ("vmm_alloc_physical", "func", "manual: vmm_alloc_physical (Mode 3 / fastboot boot)", False),
    ("kernel_aspace", "global", "manual: LK kernel vmm_aspace_t* (Mode 3 / fastboot boot)", False),
    ("avb_ops", "global", "manual: AvbOps* (fastboot boot)", False),
    ("va2pa", "func", "manual: kvaddr_to_paddr(va) (Mode 3)", False),
    ("decompress_kernel", "func", "manual: decompress_kernel (Mode 3)", False),
    ("smc_stub", "func", "manual: ATF SMC trampoline (Mode 3)", False),
    ("boot_jump", "func", "manual: arch_chain_load / boot_jump (Mode 3)", False),
)

SOC_DEFAULT_IMMS: tuple[tuple[str, str], ...] = (
    ("pg_attr_nc", "manual: normal non-cacheable page attr"),
    ("pg_attr_ro_x", "manual: RO+X page attr"),
    ("wdt_base", "manual: TOPRGU watchdog MMIO base VA"),
    ("efi_mailbox_va", "manual: 64-byte EFI handoff mailbox VA"),
    ("smc_boot_fid", "manual: MTK ATF SiP boot jump FID"),
    ("uefi_kernel_pa", "manual: ARM64 kernel load PA"),
    ("uefi_kernel_va", "manual: ARM64 kernel load VA"),
    ("uefi_dtb_pa", "manual: DTB load PA"),
    ("uefi_dtb_va", "manual: DTB load VA"),
    ("fb_boot_stage_min", "manual: RAM fastboot-boot minimum staging window"),
    ("fb_boot_stage_max", "manual: RAM fastboot-boot maximum staging window"),
)


class MtkImageError(ValueError):
    """Raised when an input binary is not a valid MTK LK container image."""


@dataclass(frozen=True)
class MtkPart:
    index: int
    header_off: int
    data_off: int
    dsize: int
    padded_size: int
    next_off: int
    name: str
    maddr: int
    mode: int
    hdr_sz: int
    img_type: int
    img_list_end: int
    align_sz: int


def parse_mtk_parts(data: bytes) -> list[MtkPart]:
    """Parse MTK subimage container part headers from raw image bytes."""
    if len(data) < MTK_PART_HDR_SIZE:
        raise MtkImageError(
            f"Image too small ({len(data)} B < {MTK_PART_HDR_SIZE} B MTK part header)"
        )
    parts: list[MtkPart] = []
    off = 0
    idx = 0
    while off + MTK_PART_HDR_SIZE <= len(data):
        vals = struct.unpack_from(MTK_PART_HDR_FMT, data, off)
        magic = vals[0]
        if magic != MTK_PART_MAGIC:
            if idx == 0:
                raise MtkImageError(
                    f"Not an MTK LK image: magic=0x{magic:08X} (expected 0x{MTK_PART_MAGIC:08X})"
                )
            break
        dsize = vals[1]
        name = vals[2].split(b"\x00", 1)[0].decode("latin-1", "replace")
        maddr = vals[3]
        mode = vals[4]
        hdr_sz = vals[6] or MTK_PART_HDR_SIZE
        img_type = vals[8]
        img_list_end = vals[9]
        align_sz = vals[10] or 16
        data_off = off + hdr_sz
        if data_off + dsize > len(data):
            raise MtkImageError(
                f"Truncated MTK part {name!r} at file@0x{off:X}: "
                f"data_off 0x{data_off:X} + dsize 0x{dsize:X} > image len 0x{len(data):X}"
            )
        padded = ((dsize + align_sz - 1) // align_sz) * align_sz if align_sz else dsize
        nxt = data_off + padded
        parts.append(
            MtkPart(
                index=idx,
                header_off=off,
                data_off=data_off,
                dsize=dsize,
                padded_size=padded,
                next_off=nxt,
                name=name,
                maddr=maddr,
                mode=mode,
                hdr_sz=hdr_sz,
                img_type=img_type,
                img_list_end=img_list_end,
                align_sz=align_sz,
            )
        )
        idx += 1
        off = nxt
        if img_list_end:
            break
    if not parts:
        raise MtkImageError("No valid MTK part headers found")
    return parts


class MtkLkImage:
    """Read-only view of an MTK LK container image and its primary LK payload."""

    def __init__(self, source: Path | str | bytes, *, name: str = "<memory>") -> None:
        if isinstance(source, (bytes, bytearray, memoryview)):
            self.path: Path | None = None
            self.label = name
            self.data = bytes(source)
        else:
            p = Path(source)
            if not p.is_file():
                raise FileNotFoundError(f"Stock LK image not found: {p}")
            self.path = p.resolve()
            self.label = str(self.path)
            self.data = self.path.read_bytes()

        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.parts = parse_mtk_parts(self.data)
        self.lk_part = next((pt for pt in self.parts if pt.name == "lk"), self.parts[0])
        self.payload_off = self.lk_part.data_off
        self.payload_size = self.lk_part.dsize
        self.end = min(self.payload_size, len(self.data) - self.payload_off)
        self.container_end = self.parts[-1].next_off
        self.arch_info = detect_lk_arch(self)
        self.arch = self.arch_info.arch
        self.arch_detail = self.arch_info.summary

    @property
    def payload(self) -> bytes:
        return self.data[self.payload_off : self.payload_off + self.end]

    def w(self, bin_off: int) -> int:
        return struct.unpack_from("<I", self.data, self.payload_off + bin_off)[0]

    def read_bytes(self, bin_off: int, length: int) -> bytes:
        return self.data[self.payload_off + bin_off : self.payload_off + bin_off + length]

    def cstr(self, bin_off: int, max_len: int = 64) -> bytes:
        raw = self.read_bytes(bin_off, max_len)
        z = raw.find(b"\x00")
        return raw[:z] if z >= 0 else raw

    def find_all(self, pat: bytes, *, aligned: bool = False) -> list[int]:
        out: list[int] = []
        buf = self.payload
        pos = 0
        while True:
            idx = buf.find(pat, pos)
            if idx < 0:
                return out
            if not aligned or (idx % 4 == 0):
                out.append(idx)
            pos = idx + 1


# ------------------------------------------------------------------ Arch detection (ARMv7 vs ARM64)
@dataclass(frozen=True)
class ArchInfo:
    arch: str       # "arm64" | "armv7" | "unknown"
    bits: int       # 64 | 32 | 0
    label: str      # e.g. "64-bit AArch64 LK2" | "32-bit ARMv7 LK" | "unknown"
    reason: str

    @property
    def summary(self) -> str:
        return f"{self.arch} ({self.label}; {self.reason})"


def detect_lk_arch(img: MtkLkImage) -> ArchInfo:
    """Detect whether an MTK LK payload is ARM64 (AArch64), ARMv7 (32-bit ARM/Thumb), or unknown."""
    if img.end < 32:
        return ArchInfo("unknown", 0, "unknown", f"payload too small ({img.end} B)")

    first8 = [img.w(i * 4) for i in range(8)]

    # 1. Classic 32-bit ARMv7 exception vector table at file@0x200 (bin@0x0..0x20):
    #    8 vectors of ARM unconditional B (0xEA......) or LDR PC, [PC, #imm] (0xE59FF...).
    arm32_vec_hits = sum(
        1
        for w in first8
        if (w & 0xFF000000) == 0xEA000000 or (w & 0xFFFFF000) == 0xE59FF000
    )

    # 2. Sample instruction signatures over the first up-to-64 KiB of payload.
    sample_words = min(img.end // 4, 0x4000)
    a64_ret = 0
    a64_nop = 0
    a64_stp_fp = 0
    a64_sys = 0
    a64_adrp_add = 0

    a32_bxlr = 0
    a32_push_lr = 0
    a32_pop_pc = 0
    a32_cp15 = 0
    a32_cond_al = 0
    nonzero_words = 0

    prev_adrp = False
    for i in range(sample_words):
        w = img.w(i * 4)
        if w == 0:
            prev_adrp = False
            continue
        nonzero_words += 1
        # AArch64 markers
        if w == INSN_RET:
            a64_ret += 1
        elif w == INSN_NOP:
            a64_nop += 1
        elif (w & 0xFF007FFF) in (0xA9007BFD, 0xA9807BFD):
            a64_stp_fp += 1
        elif (w & 0xFFD00000) in (0xD5100000, 0xD5300000):
            a64_sys += 1
        if (w & 0x9F000000) == 0x90000000:
            prev_adrp = True
        else:
            if prev_adrp and (w & 0xFF800000) == 0x91000000:
                a64_adrp_add += 1
            prev_adrp = False

        # ARMv7 32-bit markers
        if w == 0xE12FFF1E:  # bx lr
            a32_bxlr += 1
        elif (w & 0xFFFF4000) == 0xE92D4000:  # push {..., lr}
            a32_push_lr += 1
        elif (w & 0xFFFF8000) == 0xE8BD8000:  # pop {..., pc}
            a32_pop_pc += 1
        elif (w & 0xFF100F10) in (0xEE000F10, 0xEE100F10):  # mcr/mrc p15
            a32_cp15 += 1
        if (w >> 28) == 0xE:
            a32_cond_al += 1

    # Also check 16-bit Thumb prologue/epilogue markers if ARM32 word score is low.
    sample_halfs = min(img.end // 2, 0x4000)
    thumb_push_lr = 0
    thumb_pop_pc = 0
    thumb_bxlr = 0
    if arm32_vec_hits >= 5 or (a64_ret == 0 and a64_stp_fp == 0 and a64_adrp_add == 0):
        buf = img.payload
        for i in range(sample_halfs):
            hw = struct.unpack_from("<H", buf, i * 2)[0]
            if (hw & 0xFF00) == 0xB500:
                thumb_push_lr += 1
            elif (hw & 0xFF00) == 0xBD00:
                thumb_pop_pc += 1
            elif hw == 0x4770:
                thumb_bxlr += 1

    # Decide ARMv7 vector table first (unmistakable 32-bit LK1.x signature)
    a64_score = a64_ret * 4 + a64_stp_fp * 4 + a64_adrp_add * 3 + a64_sys * 2 + (1 if a64_nop >= 8 else 0)
    w0 = first8[0]
    a64_entry = (w0 & 0xFC000000) in (0x14000000, 0x94000000) or w0 == INSN_NOP
    if a64_entry and a64_score > 0:
        a64_score += 4

    a32_score = a32_bxlr * 4 + a32_push_lr * 4 + a32_pop_pc * 4 + a32_cp15 * 3
    if nonzero_words >= 64 and (a32_cond_al / nonzero_words) >= 0.45:
        a32_score += 12
    thumb_score = (thumb_push_lr + thumb_pop_pc + thumb_bxlr) if (thumb_push_lr >= 4 and thumb_pop_pc >= 4) else 0

    if arm32_vec_hits >= 5:
        return ArchInfo(
            "armv7",
            32,
            "32-bit LK",
            f"ARMv7 exception vector table at file@0x{img.payload_off:X} ({arm32_vec_hits}/8 vectors)",
        )

    if a64_score >= 4 and a64_score > a32_score * 2:
        reasons = []
        if (w0 & 0xFC000000) in (0x14000000, 0x94000000):
            reasons.append(f"entry=0x{w0:08X}")
        if a64_adrp_add:
            reasons.append(f"adrp+add={a64_adrp_add}")
        if a64_ret:
            reasons.append(f"ret={a64_ret}")
        if a64_stp_fp:
            reasons.append(f"stp_fp={a64_stp_fp}")
        if not reasons and a64_nop:
            reasons.append(f"nop={a64_nop}")
        return ArchInfo("arm64", 64, "64-bit AArch64 LK2", ", ".join(reasons[:3]))

    if (a32_score >= 12 or thumb_score >= 20) and a32_score + thumb_score > a64_score * 2:
        mode = "ARM/Thumb" if thumb_score >= 20 else "ARM32"
        return ArchInfo(
            "armv7",
            32,
            f"32-bit LK ({mode})",
            f"bx_lr={a32_bxlr}, push_lr={a32_push_lr}, cp15={a32_cp15}",
        )

    return ArchInfo("unknown", 0, "unknown", f"a64_score={a64_score}, a32_score={a32_score}")


# ------------------------------------------------------------------ AArch64 decoders
def sext(val: int, bits: int) -> int:
    return val - (1 << bits) if (val & (1 << (bits - 1))) else val


def is_ret(w: int) -> bool:
    return w == INSN_RET


def is_br(w: int) -> bool:
    return (w & 0xFFFFFC1F) == INSN_BR


def is_blr(w: int) -> bool:
    return (w & 0xFFFFFC1F) == INSN_BLR


def is_indirect(w: int) -> bool:
    return is_br(w) or is_blr(w)


def is_bl(w: int) -> bool:
    return (w & 0xFC000000) == 0x94000000


def is_b(w: int) -> bool:
    return (w & 0xFC000000) == 0x14000000


def is_adrp(w: int) -> bool:
    return (w & 0x9F000000) == 0x90000000


def is_adr(w: int) -> bool:
    return (w & 0x9F000000) == 0x10000000


def is_add_imm64(w: int) -> bool:
    return (w & 0xFF800000) == 0x91000000


def is_ldxr(w: int) -> bool:
    return (w & 0xFFFFFC00) == 0x885F7C00


def is_stxr(w: int) -> bool:
    return (w & 0xFFE0FC00) == 0x88007C00


def dec_adrp(w: int, pc: int) -> int:
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = sext((immhi << 2) | immlo, 21)
    return (pc & ~0xFFF) + (imm << 12)


def dec_adr(w: int, pc: int) -> int:
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    return pc + sext((immhi << 2) | immlo, 21)


def dec_b(w: int, pc: int) -> int:
    return pc + (sext(w & 0x3FFFFFF, 26) << 2)


def dec_bcond(w: int, pc: int) -> int:
    return pc + (sext((w >> 5) & 0x7FFFF, 19) << 2)


def dec_cbz(w: int, pc: int) -> int:
    return pc + (sext((w >> 5) & 0x7FFFF, 19) << 2)


def dec_tbz(w: int, pc: int) -> int:
    return pc + (sext((w >> 5) & 0x3FFF, 14) << 2)


def dec_ldrlit(w: int, pc: int) -> int:
    return pc + (sext((w >> 5) & 0x7FFFF, 19) << 2)


def scan_refs(img: MtkLkImage) -> dict[str, list[tuple[int, int, str]]]:
    """Scan all AArch64 PC-relative branches, adrp+add/adr materializations, and ldr-literal refs."""
    br: list[tuple[int, int, str]] = []
    mat: list[tuple[int, int, str]] = []
    lit: list[tuple[int, int, str]] = []
    n_words = img.end // 4
    # Track recent adrp per register to resolve interleaved adrp / add pairs.
    last_adrp: dict[int, tuple[int, int]] = {}
    for i in range(n_words):
        pc = i * 4
        w = img.w(pc)
        if is_b(w) or is_bl(w):
            br.append((pc, dec_b(w, pc), "bl" if (w & 0x80000000) else "b"))
        elif (w & 0xFF000010) == 0x54000000:
            br.append((pc, dec_bcond(w, pc), "b.cond"))
        elif (w & 0x7E000000) == 0x34000000:
            br.append((pc, dec_cbz(w, pc), "cbz/cbnz"))
        elif (w & 0x7E000000) == 0x36000000:
            br.append((pc, dec_tbz(w, pc), "tbz/tbnz"))
        elif is_adrp(w):
            rd = w & 0x1F
            page = dec_adrp(w, pc)
            last_adrp[rd] = (pc, page)
        elif is_adr(w):
            mat.append((pc, dec_adr(w, pc), "adr"))
            last_adrp.pop(w & 0x1F, None)
        elif is_add_imm64(w):
            rn = (w >> 5) & 0x1F
            rd = w & 0x1F
            if rn in last_adrp:
                adrp_pc, page = last_adrp[rn]
                if pc - adrp_pc <= 0x40:
                    imm12 = (w >> 10) & 0xFFF
                    if (w >> 22) & 1:
                        imm12 <<= 12
                    mat.append((adrp_pc, page + imm12, "adrp+add"))
            if rd != rn:
                last_adrp.pop(rd, None)
        elif (w & 0x3B000000) == 0x18000000:
            lit.append((pc, dec_ldrlit(w, pc), "ldr-lit"))
        elif is_ret(w) or w == 0:
            last_adrp.clear()
    return {"br": br, "mat": mat, "lit": lit}


def is_boundary(img: MtkLkImage, p: int) -> bool:
    if p < 0:
        return True
    w = img.w(p)
    return is_ret(w) or w == INSN_NOP or w == 0 or is_b(w) or is_indirect(w)


def fn_entry(img: MtkLkImage, site: int, limit: int | None = None) -> int:
    p = site
    rem = limit if limit is not None else (site // 4 + 1)
    while rem > 0 and p > 0:
        if is_boundary(img, p - 4):
            return p
        p -= 4
        rem -= 1
    return 0


def fn_extent(img: MtkLkImage, entry: int) -> int:
    p = entry + 4
    while p < img.end:
        if is_boundary(img, p - 4):
            return p
        p += 4
    return img.end


def resolve_base(img: MtkLkImage, site: int, reg: int, window: int = 0x600) -> tuple[int | None, int | None]:
    p = site - 4
    while p >= 0 and site - p <= window:
        w = img.w(p)
        if is_adrp(w) and (w & 0x1F) == reg:
            base = dec_adrp(w, p)
            nxt = p + 4
            if nxt + 4 <= img.end:
                w2 = img.w(nxt)
                if is_add_imm64(w2) and ((w2 >> 5) & 0x1F) == reg and (w2 & 0x1F) == reg:
                    base += (w2 >> 10) & 0xFFF
            return base, p
        p -= 4
    return None, None


# ------------------------------------------------------------------ Read-only signatures
def _sig_xref_string(txt: str):
    lit = txt.encode("latin-1") + b"\x00"

    def _fn(img: MtkLkImage, ctx: dict) -> set[int]:
        out: set[int] = set()
        targets = set(img.find_all(lit))
        if not targets:
            return out
        for site, tgt, kind in ctx["mat"]:
            if tgt in targets and kind in ("adrp+add", "adr"):
                entry = fn_entry(img, site)
                if entry:
                    out.add(entry)
        return out

    _fn.tag = f"xref:'{txt}'"
    return _fn


def _vtable_tail(img: MtkLkImage, slot: int) -> set[int]:
    out: set[int] = set()
    for pc in range(0, img.end - 8, 4):
        w = img.w(pc)
        if (w & 0xFFC00000) != LDR_X:
            continue
        if ((w >> 5) & 0x1F) != 0:
            continue
        if ((w >> 10) & 0xFFF) * 8 != slot:
            continue
        w2 = img.w(pc + 4)
        if is_br(w2) and ((w2 >> 5) & 0x1F) == (w & 0x1F):
            e = fn_entry(img, pc)
            if e:
                out.add(e)
    return out


def _sig_bio_read(img: MtkLkImage, ctx: dict) -> set[int]:
    return _vtable_tail(img, BIO_READ_SLOT)
_sig_bio_read.tag = "ldr xR,[x0,#0x68]; br xR"


def _sig_bio_write(img: MtkLkImage, ctx: dict) -> set[int]:
    return _vtable_tail(img, BIO_WRITE_SLOT)
_sig_bio_write.tag = "ldr xR,[x0,#0x78]; br xR"


def _bioopen_candidates(img: MtkLkImage, ctx: dict) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[int] = set()
    for site, base, kind in ctx["mat"]:
        if kind != "adrp+add":
            continue
        g = img.w(site) & 0x1F
        for j in range(1, 13):
            pc = site + 4 * j
            if pc + 4 > img.end:
                break
            w = img.w(pc)
            if not (
                (w & 0xFFC00000) == LDR_X
                and ((w >> 5) & 0x1F) == g
                and ((w >> 10) & 0xFFF) * 8 == 8
            ):
                continue
            treg = w & 0x1F
            cmp_pc = None
            key_ldr = None
            for q in range(pc, min(pc + 0x140, img.end), 4):
                w2 = img.w(q)
                if (
                    (w2 & 0xFF20001F) == CMP_X
                    and ((w2 >> 5) & 0x1F) == treg
                    and ((w2 >> 16) & 0x1F) == g
                ):
                    cmp_pc = q
                if (
                    cmp_pc is not None
                    and (w2 & 0xFFC00000) == LDR_X
                    and ((w2 >> 5) & 0x1F) == treg
                    and (w2 & 0x1F) == 0
                ):
                    if any(
                        q + 4 * k < img.end and is_bl(img.w(q + 4 * k))
                        for k in range(1, 7)
                    ):
                        key_ldr = q
                        break
            if cmp_pc is not None and key_ldr is not None:
                refc = any(
                    cmp_pc + 4 * k < img.end
                    and (is_ldxr(img.w(cmp_pc + 4 * k)) or is_stxr(img.w(cmp_pc + 4 * k)))
                    for k in range(1, 0x41)
                )
                if refc:
                    e = fn_entry(img, site)
                    if e and e not in seen:
                        seen.add(e)
                        null_check = (
                            key_ldr + 4 < img.end
                            and (img.w(key_ldr + 4) & 0xFF000000) == 0xB4000000
                        )
                        out.append({"fn": e, "null_check": null_check, "list_base": base})
            break
    out.sort(key=lambda d: d["fn"])
    return out


def _sig_bio_open(img: MtkLkImage, ctx: dict) -> set[int]:
    return {d["fn"] for d in _bioopen_candidates(img, ctx)}
_sig_bio_open.tag = "list-walk+strcmp+refcount"


def _sig_bio_open_label(img: MtkLkImage, ctx: dict) -> set[int]:
    return {d["fn"] for d in _bioopen_candidates(img, ctx) if d["null_check"]}
_sig_bio_open_label.tag = "list-walk+strcmp+refcount[null-guarded key]"


def _sig_bio_close(img: MtkLkImage, ctx: dict) -> set[int]:
    out: set[int] = set()
    for pc in range(0, img.end - 0x18, 4):
        w = img.w(pc)
        if not is_ldxr(w):
            continue
        rn, rt = (w >> 5) & 0x1F, w & 0x1F
        for k in (1, 2, 3, 4):
            w2 = img.w(pc + 4 * k)
            if not is_stxr(w2) or ((w2 >> 5) & 0x1F) != rn or (w2 & 0x1F) != rt:
                continue
            w3 = img.w(pc + 4 * (k + 1))
            if (w3 & 0xFF000000) != 0x35000000 or (w3 & 0x1F) != ((w2 >> 16) & 0x1F):
                break
            imm19 = sext((w3 >> 5) & 0x7FFFF, 19)
            if pc + 4 * (k + 1) + imm19 * 4 != pc:
                break
            dec = any((img.w(pc + 4 * j) & 0xFF800000) == 0x71000000 for j in range(1, k))
            if not dec:
                break
            fn = fn_entry(img, pc)
            if not fn:
                break
            body = [img.w(fn + 4 * j) for j in range(min(0x40, (img.end - fn) // 4))]
            slot = any(
                (b & 0xFFC00000) == LDR_X and ((b >> 10) & 0xFFF) * 8 == BIO_CLOSE_SLOT
                for b in body
            )
            blr = any(is_blr(b) for b in body)
            unlink = any(
                (b & 0xFFC00000) == 0xA9000000 and ((b >> 10) & 0x1F) == 31 and (b & 0x1F) == 31
                for b in body
            )
            if slot and blr and not unlink:
                out.add(fn)
            break
    return out
_sig_bio_close.tag = "atomic dec-triad + ops[0x98] blr + no unlink"


def _sig_memalign(img: MtkLkImage, ctx: dict) -> set[int]:
    guarded: set[int] = set()
    for site, _base, kind in ctx["mat"]:
        if kind != "adrp+add":
            continue
        g = img.w(site) & 0x1F
        for j in range(1, 9):
            pc = site + 4 * j
            if pc + 4 > img.end:
                break
            w = img.w(pc)
            if (
                (w & 0xFFC00000) == LDR_X
                and ((w >> 5) & 0x1F) == g
                and ((w >> 10) & 0xFFF) * 8 == 8
            ):
                treg = w & 0x1F
                for m in range(1, 5):
                    if pc + 4 * m >= img.end:
                        break
                    w2 = img.w(pc + 4 * m)
                    if (
                        (w2 & 0xFF20001F) == CMP_X
                        and ((w2 >> 5) & 0x1F) == treg
                        and ((w2 >> 16) & 0x1F) == g
                    ):
                        e = fn_entry(img, site)
                        if e:
                            guarded.add(e)
                break
    out: set[int] = set()
    for e in guarded:
        ext = fn_extent(img, e)
        s0: set[int] = set()
        s1: set[int] = set()
        ok0 = ok1 = False
        for pc in range(e, ext, 4):
            w = img.w(pc)
            if (w & 0xFFE0FFE0) == MOV_REG_X and ((w >> 16) & 0x1F) == 1:
                s1.add(w & 0x1F)
            elif (w & 0xFFE0FFE0) == MOV_REG_X and ((w >> 16) & 0x1F) == 0:
                s0.add(w & 0x1F)
            elif (w & 0xFFE0FFE0) == MOV_REG_X and (w & 0x1F) == 0 and ((w >> 16) & 0x1F) in s1:
                ok0 = True
            elif (w & 0xFFE0FFE0) == MOV_REG_W and (w & 0x1F) == 1 and ((w >> 16) & 0x1F) in s0:
                ok1 = True
        if ok0 and ok1:
            out.add(e)
    return out
_sig_memalign.tag = "list-guarded wrapper that swaps argv(p0,p1)"


def _sig_free(img: MtkLkImage, ctx: dict) -> set[int]:
    out: set[int] = set()
    for pc in range(4, img.end - 12, 4):
        w = img.w(pc)
        if not is_b(w) or not is_boundary(img, pc - 4):
            continue
        t = dec_b(w, pc)
        if not (0 <= t < img.end - 12):
            continue
        w0, w1 = img.w(t), img.w(t + 4)
        if (w0 & 0xFF000000) != 0xB4000000:
            continue
        if (w1 & 0xFFC00000) != 0xA9400000:
            continue
        if ((w1 >> 5) & 0x1F) != 0:
            continue
        if ((w1 >> 15) & 0x7F) < 0x40:
            continue
        out.add(pc)
    return out
_sig_free.tag = "1-instr thunk -> fn(cbz x0; ldp ..,[x0,#-imm])"


def _sig_fb_state(img: MtkLkImage, ctx: dict) -> set[int]:
    out: set[int] = set()
    for pc in range(0, img.end - 8, 4):
        w = img.w(pc)
        if (w & 0xFFC00000) != LDR_W or ((w >> 10) & 0xFFF) * 4 != 0xA0:
            continue
        base, _ = resolve_base(img, pc, (w >> 5) & 0x1F)
        if base is None:
            continue
        w2 = img.w(pc + 4)
        if (
            (w2 & 0xFFC0001F) == CMP_W
            and ((w2 >> 5) & 0x1F) == (w & 0x1F)
            and ((w2 >> 10) & 0xFFF) == 1
        ):
            out.add(base + 0xA0)
    return out
_sig_fb_state.tag = "ldr w,[page,#0xa0]; cmp w,#1"


def _sig_fb_ctx(img: MtkLkImage, ctx: dict) -> set[int]:
    out: set[int] = set()
    for pc in range(0, img.end - 8, 4):
        w = img.w(pc)
        if (w & 0xFFC00000) != LDR_X or ((w >> 10) & 0xFFF) * 8 != 0xB8:
            continue
        rt = w & 0x1F
        base, _ = resolve_base(img, pc, (w >> 5) & 0x1F)
        if base is None:
            continue
        offs: set[int] = set()
        for j in range(1, 0x60):
            q = pc + 4 * j
            if q + 40 > img.end:
                break
            w2 = img.w(q)
            if (w2 & 0xFFC00000) == LDR_X and ((w2 >> 5) & 0x1F) == rt:
                r2 = w2 & 0x1F
                for k in range(1, 10):
                    w3 = img.w(q + 4 * k)
                    if is_blr(w3) and ((w3 >> 5) & 0x1F) == r2:
                        offs.add(((w2 >> 10) & 0xFFF) * 8)
        if len(offs) >= 2:
            out.add(base + 0xB8)
    return out
_sig_fb_ctx.tag = "slot #0xb8 -> >=2 vtable offsets dispatched by blr"


def _sig_dl_pair(img: MtkLkImage, ctx: dict) -> dict[str, set[int]]:
    bases: set[tuple[int, int, str]] = set()
    for pc in range(0, img.end - 8, 4):
        w = img.w(pc)
        if (w & 0xFFC00000) == LDR_X:
            imm, sz = ((w >> 10) & 0xFFF) * 8, "x"
        elif (w & 0xFFC00000) == LDR_W:
            imm, sz = ((w >> 10) & 0xFFF) * 4, "w"
        else:
            continue
        if imm not in (DL_BUF_OFF, DL_LEN_OFF):
            continue
        base, _ = resolve_base(img, pc, (w >> 5) & 0x1F)
        if base is not None:
            bases.add((base, imm, sz))
    good = {
        b for b, i, s in bases
        if i == DL_BUF_OFF and s == "x" and (b, DL_LEN_OFF, "w") in bases
    }
    return {
        "dl_base": {b + DL_BUF_OFF for b in good},
        "dl_size": {b + DL_LEN_OFF for b in good},
    }
_sig_dl_pair.tag = "pair: ldr x,[base,#0xd0] + ldr w,[base,#0x140]"


def _sig_efuse_get(img: MtkLkImage, ctx: dict) -> set[int]:
    out: set[int] = set()
    for pc in range(0, max(0, img.end - 4 * EFUSE_WINDOW), 4):
        w = img.w(pc)
        if (w & 0xFFC0001F) != 0x7100001F or ((w >> 10) & 0xFFF) != EFUSE_IDX:
            continue
        rn = (w >> 5) & 0x1F
        for k in range(1, EFUSE_WINDOW):
            w2 = img.w(pc + 4 * k)
            if (w2 & 0xFFE00C00) == 0xB8600800 and ((w2 >> 16) & 0x1F) == rn:
                e = fn_entry(img, pc)
                if e:
                    out.add(e)
                break
    return out
_sig_efuse_get.tag = "cmp wR,#0xdb + ldr wM,[xP,wR,uxtw#2]"


def _sig_cmd_handler(cmd: str):
    lit = cmd.encode("latin-1") + b"\x00"

    def _fn(img: MtkLkImage, ctx: dict) -> set[int]:
        out: set[int] = set()
        for loc in img.find_all(lit):
            for pc in range(0, img.end - 8, 4):
                w = img.w(pc)
                if not is_add_imm64(w) or ((w >> 5) & 0x1F) != (w & 0x1F):
                    continue
                base, _ = resolve_base(img, pc, (w >> 5) & 0x1F)
                if base is None or base + ((w >> 10) & 0xFFF) != loc:
                    continue
                for q in range(max(0, pc - 0x10), min(img.end - 8, pc + 0x14), 4):
                    if q == pc:
                        continue
                    w2 = img.w(q)
                    if not is_add_imm64(w2) or ((w2 >> 5) & 0x1F) != (w2 & 0x1F):
                        continue
                    b2, _ = resolve_base(img, q, (w2 >> 5) & 0x1F)
                    if b2 is None:
                        continue
                    tgt = b2 + ((w2 >> 10) & 0xFFF)
                    if tgt == loc or not (0 <= tgt < img.end - 8) or (tgt % 4):
                        continue
                    if is_boundary(img, tgt - 4):
                        out.add(tgt)
                break
        return out

    _fn.tag = f"register-table arg pair: '{cmd}' + NUL, handler fn"
    return _fn


def _sig_fastboot_register_bl(img: MtkLkImage, ctx: dict) -> set[int]:
    """Identify fastboot_register(cmd, handler, ...) via bl following 'flash:' / 'erase:' pairs."""
    out: set[int] = set()
    for cmd in ("flash:", "erase:", "reboot-bootloader"):
        for loc in img.find_all(cmd.encode("latin-1") + b"\x00"):
            for site, tgt, kind in ctx["mat"]:
                if tgt == loc and kind in ("adrp+add", "adr"):
                    for q in range(site + 4, min(site + 0x28, img.end - 4), 4):
                        w = img.w(q)
                        if is_bl(w):
                            target = dec_b(w, q)
                            if 0 <= target < img.end:
                                out.add(target)
                            break
    return out
_sig_fastboot_register_bl.tag = "bl target after 'flash:'/'erase:' registration pair"


SCAN_SIGNATURES: tuple[tuple[str, str, Any], ...] = (
    ("okay", "func", _sig_xref_string("OKAY")),
    ("fail", "func", _sig_xref_string("FAIL")),
    ("info", "func", _sig_xref_string("INFO%s")),
    ("bio_open", "func", _sig_bio_open),
    ("bio_open_label", "func", _sig_bio_open_label),
    ("bio_read", "func", _sig_bio_read),
    ("bio_write", "func", _sig_bio_write),
    ("bio_close", "func", _sig_bio_close),
    ("memalign", "func", _sig_memalign),
    ("free", "func", _sig_free),
    ("fb_state", "global", _sig_fb_state),
    ("fb_ctx", "global", _sig_fb_ctx),
    ("dl_base", "global", _sig_dl_pair),
    ("dl_size", "global", _sig_dl_pair),
    ("efuse_get", "func", _sig_efuse_get),
    ("cmd_flash", "func", _sig_cmd_handler("flash:")),
    ("cmd_erase", "func", _sig_cmd_handler("erase:")),
    ("fastboot_register", "hook", _sig_fastboot_register_bl),
)

HOOK_STRING_ANCHORS: tuple[tuple[str, str], ...] = (
    ("writable_deny_sites", "partition is not writable"),
    ("fastboot_banner", "FASTBOOT"),
    ("reboot_bootloader_cmd", "reboot-bootloader"),
    ("reboot_fastboot_cmd", "reboot-fastboot"),
    ("getvar_cmd", "getvar:"),
    ("download_cmd", "download:"),
    ("mblock_tag", "mblock"),
)


@dataclass
class CandidateHit:
    name: str
    kind: str
    sig: str
    hits: int
    candidates: list[int]
    status: str  # "UNIQUE" | "AMBIGUOUS" | "MISSING"


def scan_candidates(
    img: MtkLkImage,
    *,
    alias_base: int = DEFAULT_ALIAS_BASE,
) -> tuple[list[CandidateHit], list[CandidateHit]]:
    """Read-only scan of L1 API symbols and generic hook anchors. Never writes any file."""
    refs = scan_refs(img)
    ctx = {"mat": refs["mat"], "br": refs["br"], "lit": refs["lit"]}
    sym_hits: list[CandidateHit] = []
    cache_dict: dict[Any, dict[str, set[int]]] = {}

    for name, kind, fn in SCAN_SIGNATURES:
        if fn in cache_dict:
            raw_set = cache_dict[fn].get(name, set())
        else:
            res = fn(img, ctx)
            if isinstance(res, dict):
                cache_dict[fn] = res
                raw_set = res.get(name, set())
            else:
                raw_set = set(res)
        cands = sorted(raw_set)
        if kind == "global":
            cands = [(alias_base + c) & 0xFFFFFFFF for c in cands]
        status = "UNIQUE" if len(cands) == 1 else ("AMBIGUOUS" if len(cands) > 1 else "MISSING")
        sym_hits.append(
            CandidateHit(
                name=name,
                kind=kind,
                sig=getattr(fn, "tag", ""),
                hits=len(cands),
                candidates=cands,
                status=status,
            )
        )

    hook_hits: list[CandidateHit] = []
    for anchor_name, text in HOOK_STRING_ANCHORS:
        lit = text.encode("latin-1")
        str_locs = set(img.find_all(lit))
        sites: set[int] = set()
        for site, tgt, kind in ctx["mat"]:
            if tgt in str_locs and kind in ("adrp+add", "adr"):
                sites.add(site)
        cands = sorted(sites)
        status = "UNIQUE" if len(cands) == 1 else ("AMBIGUOUS" if len(cands) > 1 else "MISSING")
        hook_hits.append(
            CandidateHit(
                name=anchor_name,
                kind="hook_xref",
                sig=f"xref:'{text}'",
                hits=len(cands),
                candidates=cands,
                status=status,
            )
        )

    return sym_hits, hook_hits


# ------------------------------------------------------------------ Validation
@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unknown_syms: list[str] = field(default_factory=list)
    missing_required_syms: list[str] = field(default_factory=list)
    missing_core_syms: list[str] = field(default_factory=list)
    missing_fbui_syms: list[str] = field(default_factory=list)
    bad_hits_syms: list[str] = field(default_factory=list)
    unverified_caves: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def _collect_caves(prof: dict[str, Any]) -> list[dict[str, Any]]:
    raw = prof.get("cave")
    if raw is None:
        return []
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [c for c in raw if isinstance(c, dict)]
    return []


def validate_profile(
    prof: dict[str, Any],
    *,
    required_syms: tuple[str, ...] | list[str] | None = None,
    require_patches: bool = False,
    allow_unverified_cave: bool = False,
    strict_cave: bool = False,
    require_fbui_syms: bool = True,
) -> ValidationReport:
    """Fail-closed validation of a resolved profile dict."""
    rep = ValidationReport()

    # 0. Architecture guard (mirror build-verify / v24 patches target ARM64 LK2 only)
    dev_sec = prof.get("device")
    if isinstance(dev_sec, dict):
        arch = str(dev_sec.get("arch", "")).strip().lower()
        if arch == "armv7":
            rep.errors.append(
                "[device].arch='armv7' (32-bit LK): mirror build-verify and v24 AArch64 patch chain "
                "only support ARM64 LK2; refusing to apply AArch64 patches to an ARMv7 target. "
                "See docs/SLOT-C-GUIDE_zh-CN.md for ARMv7 C slot support."
            )

    # 1. [slot_policy]
    sp = prof.get("slot_policy")
    if not isinstance(sp, dict):
        rep.errors.append("Missing or invalid [slot_policy] table (must declare work and fallback)")
    else:
        try:
            validate_pair(str(sp.get("work", "")), str(sp.get("fallback", "")))
        except SlotPolicyError as exc:
            rep.errors.append(f"Invalid [slot_policy]: {exc}")

    # 2. [image]
    img = prof.get("image")
    if not isinstance(img, dict):
        rep.errors.append("Missing [image] table")
    else:
        sha = str(img.get("sha256", "")).strip()
        if not HEX64_RE.match(sha):
            rep.errors.append(
                f"[image].sha256 is missing or UNKNOWN ({sha!r}); must be a 64-char hex SHA-256"
            )
        if "alias_base" not in img or isinstance(img.get("alias_base"), bool):
            rep.errors.append("Missing integer [image].alias_base")
        ab = img.get("allow_bin")
        if ab is not None:
            if not (isinstance(ab, list) and len(ab) == 2 and int(ab[0]) < int(ab[1])):
                rep.errors.append(f"Invalid [image].allow_bin={ab!r} (expected [lo, hi] with lo < hi)")

    # 3. [[sym]]
    sym_map: dict[str, dict[str, Any]] = {}
    for entry in prof.get("sym", []):
        if not isinstance(entry, dict) or "name" not in entry:
            rep.errors.append(f"Malformed [[sym]] entry: {entry!r}")
            continue
        nm = str(entry["name"])
        sym_map[nm] = entry
        has_addr = "addr" in entry and not isinstance(entry["addr"], bool) and isinstance(entry["addr"], int)
        hits = entry.get("hits")
        bad_hits = has_addr and hits is not None and entry.get("auto", True) and int(hits) != 1
        if bad_hits:
            rep.bad_hits_syms.append(f"{nm}(hits={int(hits)})")
        is_unknown = (not has_addr) or bad_hits
        if is_unknown:
            rep.unknown_syms.append(nm)

    if required_syms is not None:
        req_list = list(required_syms)
    elif require_fbui_syms:
        req_list = list(REQUIRED_BUILD_SYMS)
    else:
        req_list = list(CORE_REQUIRED_SYMS)

    core_set = set(CORE_REQUIRED_SYMS)
    fbui_set = set(FBUI_PRO_EXTRA_SYMS)
    missing_addr_syms: list[str] = []
    req_bad_hits: list[str] = []

    for req_name in req_list:
        s = sym_map.get(req_name)
        has_addr = (
            s is not None
            and "addr" in s
            and not isinstance(s["addr"], bool)
            and isinstance(s["addr"], int)
        )
        if not has_addr:
            rep.missing_required_syms.append(req_name)
            missing_addr_syms.append(req_name)
            if req_name in core_set:
                rep.missing_core_syms.append(req_name)
            elif req_name in fbui_set:
                rep.missing_fbui_syms.append(req_name)
        elif s is not None and s.get("auto", True) and s.get("hits") is not None and int(s["hits"]) != 1:
            rep.missing_required_syms.append(req_name)
            req_bad_hits.append(f"{req_name}(hits={int(s['hits'])})")

    if req_bad_hits:
        rep.errors.append(
            f"{len(req_bad_hits)} symbol(s) have `addr` filled but `hits != 1` "
            f"(still left from init?): {', '.join(req_bad_hits)}. "
            "Set `hits = 1` (or `auto = false` / remove `hits`) after verifying in IDA/Ghidra."
        )

    if missing_addr_syms:
        if required_syms is None:
            core_miss = [nm for nm in missing_addr_syms if nm in core_set]
            fbui_miss = [nm for nm in missing_addr_syms if nm in fbui_set]
            other_miss = [nm for nm in missing_addr_syms if nm not in core_set and nm not in fbui_set]
            groups: list[str] = []
            if core_miss:
                groups.append(f"core L1/slot ({len(core_miss)}): {', '.join(core_miss)}")
            if fbui_miss:
                groups.append(
                    f"optional Mode 3/UEFI/fbui_pro ({len(fbui_miss)}; pass --skip-slots to skip): "
                    + ", ".join(fbui_miss)
                )
            if other_miss:
                groups.append(f"other ({len(other_miss)}): {', '.join(other_miss)}")
            rep.errors.append(
                f"{len(missing_addr_syms)} required symbol(s) UNKNOWN or missing addr -- "
                + " | ".join(groups)
            )
        else:
            rep.errors.append(
                f"{len(missing_addr_syms)} required symbol(s) UNKNOWN or missing addr: "
                + ", ".join(missing_addr_syms)
            )

    if required_syms is None and not require_fbui_syms:
        opt_fbui_miss = [
            nm for nm in FBUI_PRO_EXTRA_SYMS
            if not (
                (s := sym_map.get(nm)) is not None
                and "addr" in s
                and not isinstance(s["addr"], bool)
                and isinstance(s["addr"], int)
            )
        ]
        if opt_fbui_miss:
            rep.missing_fbui_syms.extend(opt_fbui_miss)
            rep.warnings.append(
                f"{len(opt_fbui_miss)} optional Mode 3/UEFI/fbui_pro symbol(s) not filled "
                f"(skipped due to --skip-slots): {', '.join(opt_fbui_miss)}"
            )

    # 4. [cave] / [[cave]] exec_verified fail-closed checks
    patches = prof.get("patch") or []
    patch_spans: list[tuple[str, int, int]] = []
    for pt in patches:
        if isinstance(pt, dict) and "body_off" in pt and "write_bytes" in pt:
            try:
                lo = int(pt["body_off"])
                ln = len(bytes.fromhex(str(pt["write_bytes"])))
                patch_spans.append((str(pt.get("name", "?")), lo, lo + ln))
            except ValueError:
                pass

    for cave in _collect_caves(prof):
        cname = str(cave.get("name", "cave"))
        exec_ver = bool(cave.get("exec_verified", False))
        prov = str(cave.get("provenance", "")).strip()
        status = str(cave.get("status", "")).strip().upper()
        c_lo = int(cave.get("bin", 0))
        c_hi = int(cave.get("end", 0))

        if exec_ver and not prov:
            rep.errors.append(
                f"[cave] {cname!r} declares exec_verified=true without non-empty provenance"
            )
        if not exec_ver:
            rep.unverified_caves.append(cname)
            hit_patches = [
                pname for pname, plo, phi in patch_spans if c_lo < c_hi and plo < c_hi and c_lo < phi
            ]
            if hit_patches and not allow_unverified_cave:
                rep.errors.append(
                    f"[cave] {cname!r} (0x{c_lo:X}..0x{c_hi:X}) has exec_verified=false "
                    f"but is targeted by patch(es): {', '.join(hit_patches)}"
                )
            elif strict_cave and not allow_unverified_cave:
                rep.errors.append(
                    f"[cave] {cname!r} (0x{c_lo:X}..0x{c_hi:X}, status={status or 'UNVERIFIED'}) "
                    "has exec_verified=false (--strict-cave); verify executability & provenance or remove unused cave"
                )
            else:
                rep.warnings.append(
                    f"Unused [cave] {cname!r} (0x{c_lo:X}..0x{c_hi:X}) has exec_verified=false "
                    "(not targeted by any patch; verify before targeting or remove if unused)"
                )

    # 5. Patches presence check
    if require_patches and len(patches) == 0:
        rep.errors.append(
            "Profile contains 0 [[patch]] entries; uncomment/port [[patch]] entries in fw/<ver>.toml "
            "(see docs/PORTING_zh-CN.md for minimal [[patch]] format) before running build-verify"
        )

    return rep


# ------------------------------------------------------------------ Scaffolding
MAX_INIT_CAVES = 8


def validate_slug(value: str, label: str) -> str:
    s = value.strip()
    if not SLUG_RE.match(s) or ".." in s:
        raise ValueError(
            f"Invalid {label} {value!r}: use only ASCII letters, digits, '.', '_', '-' "
            "(must start with alphanumeric, max 64 chars)"
        )
    return s


def render_device_toml(
    *,
    vendor: str,
    device: str,
    model: str | None = None,
    soc: str | None = None,
    soc_extends: str | None = None,
    work_slot: str = "lk_a",
    fallback_slot: str = "lk_b",
    arch: str = "arm64",
) -> str:
    """Render a clean, zero-Z8-remnant device.toml."""
    work_slot, fallback_slot = validate_pair(work_slot, fallback_slot)
    disp_model = model or f"{vendor} {device}"
    disp_soc = soc or "UNKNOWN"
    norm_arch = arch if arch in ("arm64", "armv7", "unknown") else "unknown"
    lines = [
        f"# profiles/devices/{vendor}/{device}/device.toml -- Shared device profile (generated by port_wizard.py).",
        "# Edit [device] and [screen] metadata as needed; firmware-specific values live in fw/<ver>.toml.",
    ]
    if norm_arch == "armv7":
        lines.append(
            "# NOTE: Detected ARMv7 (32-bit LK). Mirror auto-scan & v24 mirror patches target ARM64 LK2 only;"
        )
        lines.append(
            "#       for ARMv7 C slot modules see docs/SLOT-C-GUIDE_zh-CN.md."
        )
    lines.append("")
    if soc_extends and norm_arch != "armv7":
        lines.append(f'extends = "{soc_extends}"')
    lines.extend([
        "schema_version = 2",
        "",
        "[slot_policy]",
        f'work     = "{work_slot}"',
        f'fallback = "{fallback_slot}"',
        "",
        "[features]",
        "write_guard = true",
        "",
        "# Slot-module family that owns the screen (core/slot_ui.py backend registry).",
        "# fbui_pro  = ambient + AMBA asset + Classic ABL (needs the fbui_pro symbol set)",
        "# fbui_xaga = device-local renderer using only the L1 API table",
        "[slot_ui]",
        f'backend = "{DEFAULT_SLOT_UI_BACKEND}"',
        "",
        "[device]",
        f'vendor = "{vendor}"',
        f'device = "{device}"',
        f'model  = "{disp_model}"',
        f'soc    = "{disp_soc}"',
        f'arch   = "{norm_arch}"',
        "",
        "[screen]",
        "width       = 1080",
        "height      = 2400",
        "bpp         = 32",
        'orientation = "portrait"',
        "",
    ])
    if norm_arch == "armv7":
        lines.extend([
            "[image]",
            "# ARMv7 (32-bit LK): do NOT use ARM64 alias_base (0xFFFF000080000000).",
            "# Fill your 32-bit LK load base manually if manually adapting mirror hooks.",
            "# alias_base = 0x4C400000",
            "append_limit = 0x600000",
            "",
        ])
    elif not soc_extends:
        lines.extend([
            "[image]",
            f"alias_base   = 0x{DEFAULT_ALIAS_BASE:X}",
            "append_limit = 0x600000",
            "",
            "[arena]",
            'carrier = "lk_subimage:mods"',
            "ram_va  = 0xFFFF000080600000",
            "size    = 0x400000",
            "block   = 0x200000",
            "align   = 8",
            "",
            "[module]",
            'magic = "STG1RUN"',
            "fixed = true",
            "",
        ])
    return "\n".join(lines)


def _sort_caves_largest_first(caves: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(caves, key=lambda c: (-int(c.get("usable_bytes", 0)), int(c.get("bin", 0))))


INIT_ALLOW_BIN_LO = 0x200


def _default_allow_bin(payload_size: int) -> tuple[int, int]:
    """Default [lo, hi) bin-coordinate window emitted by init.

    `allow_bin` is in **bin** coordinates (body_off space), so its upper bound is the
    payload SIZE, not the file offset of the payload.  The lower bound keeps the
    first 0x200 B of the payload (entry / vector area) off-limits.  (Firmware
    profiles in this repo have always used [0x200, payload_size]; earlier scaffolds
    emitted [payload_bin, payload_size], which silently broke every multi-part MTK
    container whose `lk` part is not the first one.)
    """
    lo = INIT_ALLOW_BIN_LO if payload_size > INIT_ALLOW_BIN_LO else 0
    return lo, max(lo, payload_size)


def render_fw_toml(
    *,
    vendor: str,
    device: str,
    fw: str,
    sha256: str,
    payload_bin: int,
    payload_size: int,
    caves: list[dict[str, Any]],
    has_soc_extends: bool = False,
    arch: str = "arm64",
    claims_filename: str | None = None,
    max_caves: int = MAX_INIT_CAVES,
) -> str:
    """Render a clean fw/<ver>.toml with all symbols defaulting to UNKNOWN and caves exec_verified=false."""
    norm_arch = arch if arch in ("arm64", "armv7", "unknown") else "unknown"
    sorted_caves = _sort_caves_largest_first(caves)
    kept_caves = sorted_caves[:max_caves]

    lines = [
        f"# profiles/devices/{vendor}/{device}/fw/{fw}.toml -- Stock LK firmware profile.",
        "# Generated by scripts/port_wizard.py init (zero device-specific address assumptions).",
        "# Discipline:",
        "#   - Every [[sym]] defaults to UNKNOWN (no `addr`). Fill `addr` only after IDA/Ghidra verification.",
        "#   - When filling `addr` on an `auto = true` symbol, also set `hits = 1` (or `auto = false`).",
        "#   - Every cave candidate is marked `exec_verified = false` (inferred static zero-run only).",
        "",
        'extends = "../device.toml"',
        "schema_version = 2",
        "",
        "[firmware]",
        f'version = "{fw}"',
        f'arch    = "{norm_arch}"',
    ]
    if claims_filename:
        lines.append(f'claims  = "{claims_filename}"')
    allow_lo, allow_hi = _default_allow_bin(payload_size)
    lines.extend([
        "",
        "[image]",
        f'sha256    = "{sha256}"',
        f"payload   = {{ bin = 0x{payload_bin:X}, size = 0x{payload_size:X} }}",
        f"allow_bin = [0x{allow_lo:X}, 0x{allow_hi:X}]",
    ])
    if norm_arch != "armv7":
        lines.append('# alias_base = 0x...  # REQUIRED: VA of bin@0x0 = your LK link base')
    lines.extend([
        '# path    = "${WORK_ROOT}/path/to/your/stock-lk.img"',
        "",
        "# ---- Symbols (ALL UNKNOWN BY DEFAULT; verify in IDA/Ghidra before adding `addr`) ----",
    ])
    for name, kind, sig, is_auto in SCAFFOLD_SYMBOLS:
        lines.append("[[sym]]")
        lines.append(f'name = "{name}"')
        if norm_arch == "armv7":
            lines.append(f'kind = "{kind}"')
            lines.append(f'sig  = "manual (ARMv7 32-bit LK): locate {name} in IDA/Ghidra"')
            lines.append("auto = false")
        else:
            if is_auto:
                lines.append("hits = 0")
            lines.append(f'kind = "{kind}"')
            lines.append(f'sig  = "{sig}"')
            lines.append(f"auto = {'true' if is_auto else 'false'}")
        lines.append("")

    if not has_soc_extends and norm_arch != "armv7":
        lines.append("# ---- Platform immediates (UNKNOWN unless inherited from profiles/soc/<soc>.toml) ----")
        for name, sig in SOC_DEFAULT_IMMS:
            lines.append("[[sym]]")
            lines.append(f'name = "{name}"')
            lines.append('kind = "imm"')
            lines.append(f'sig  = "{sig}"')
            lines.append("auto = false")
            lines.append("")

    lines.append("# ---- Static all-zero cave candidates (NEVER blindly mark exec_verified = true) ----")
    if len(sorted_caves) > len(kept_caves):
        lines.append(
            f"# Showing top {len(kept_caves)} of {len(sorted_caves)} candidates sorted by usable_bytes descending; "
            "run scripts/scan_holes.py for full list."
        )
    elif sorted_caves:
        lines.append(
            f"# {len(sorted_caves)} candidate(s) sorted by usable_bytes descending."
        )
    if kept_caves:
        for idx, c in enumerate(kept_caves):
            lines.append("[[cave]]")
            lines.append(f'name          = "zero_cand_{idx}_0x{c["bin"]:X}"')
            lines.append(f'bin           = 0x{c["bin"]:X}')
            lines.append(f'end           = 0x{c["end"]:X}')
            lines.append('status        = "INFERRED"')
            lines.append('src           = "scan_holes:static"')
            lines.append("exec_verified = false")
            pc_ref_note = (
                "pc_refs=skipped(armv7)"
                if norm_arch == "armv7"
                else f'pc_refs={c["pc_refs"]}'
            )
            lines.append(
                f'provenance    = "inferred: static all-zero run ({c["usable_bytes"]} B aligned, '
                f'{pc_ref_note}); NOT exec_verified"'
            )
            lines.append("")
    else:
        lines.append("[cave]")
        lines.append('name          = "none_found"')
        lines.append("bin           = 0x0")
        lines.append("end           = 0x0")
        lines.append('status        = "INFERRED"')
        lines.append('src           = "scan_holes:static"')
        lines.append("exec_verified = false")
        lines.append('provenance    = "inferred: no >= threshold zero-hole found; NOT exec_verified"')
        lines.append("")

    lines.extend([
        "[fastboot]",
        "# register = 0x0  # UNKNOWN -- fill after verifying fastboot_register in IDA/Ghidra",
        "",
        "# ---- Patch entries (uncomment and adapt after verifying exact stock bytes in IDA/Ghidra) ----",
        "# Every [[patch]] requires equal-length hex `expect_bytes` (exact stock bytes) and `write_bytes`.",
        "# [[patch]]",
        '# name         = "example_hook"',
        '# container    = "lk"',
        "# body_off     = 0x1000           # bin offset inside `lk` payload (file_off = payload.bin + body_off)",
        '# expect_bytes = "00000000"       # exact stock bytes at container@body_off',
        (
            '# write_bytes  = "00f020e3"       # replacement bytes (same length; e.g. ARMv7 NOP)'
            if norm_arch == "armv7"
            else '# write_bytes  = "1f2003d5"       # replacement bytes (same length; e.g. AArch64 NOP)'
        ),
        '# note         = "Replace with verified device-specific hook/patch (see docs/PORTING_zh-CN.md)"',
        "",
    ])
    return "\n".join(lines)


def render_claims_json(
    *,
    vendor: str,
    device: str,
    fw: str,
    sha256: str,
    payload_bin: int,
    payload_size: int,
    caves: list[dict[str, Any]],
    arch: str = "arm64",
    max_caves: int = MAX_INIT_CAVES,
) -> str:
    """Render a minimal per-device/per-firmware claims.json skeleton for build/orchestrate.py G0."""
    sorted_caves = _sort_caves_largest_first(caves)[:max_caves]
    regions: list[dict[str, Any]] = []
    for idx, c in enumerate(sorted_caves):
        lo = int(c["bin"])
        hi = int(c["end"])
        regions.append(
            {
                "name": f"zero_cand_{idx}_0x{lo:X}",
                "bin_start": lo,
                "bin_end": hi,
                "bin_hex": f"0x{lo:X}..0x{hi:X}",
                "length": max(0, hi - lo),
                "kind": "free",
                "exec_role": "spare",
                "exec_verified": False,
                "status": "INFERRED",
                "owner": None,
                "source": "port_wizard init static zero-run scan (NOT exec_verified)",
            }
        )
    coord = (
        "bin = file - 0x200 ; ARMv7 32-bit LK (fill device load base manually)"
        if arch == "armv7"
        else f"bin = file - 0x{payload_bin:X} ; VA = bin + image.alias_base (set from your LK link base)"
    )
    allow_lo, allow_hi = _default_allow_bin(payload_size)
    doc = {
        "schema": 2,
        "device": f"{vendor}/{device}",
        "firmware": fw,
        "arch": arch,
        "coordinate": coord,
        "image_sha256": sha256,
        "allow_bin": [allow_lo, allow_hi],
        "note": (
            f"Per-firmware claims skeleton for {vendor}/{device}/{fw} "
            "(generated by port_wizard.py init). All inferred caves are exec_verified=false "
            "until verified on RX page tables or hardware."
        ),
        "regions": regions,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"

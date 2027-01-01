#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/emu_fbui_xaga.py -- Unicorn offline checks for core/fbui_xaga.py.

Emulates the xaga fbui boot-menu slot module (ARM64 PIC, L1 API only) against a
synthetic GraphicsDevice + framebuffer + stock menu item table and asserts the
observable contract:

  * EVT_EARLY_INIT (1) returns 0 and paints nothing.
  * EVT_FASTBOOT_LOGO (2) returns 1, records sel=0/drawn=1, paints the header /
    accent / one box per valid stock entry and calls disp_update.
  * EVT_FASTBOOT_TICK (3) with arg>=0x100 (key poll tick) returns 1 without
    repainting; an unchanged menu index does not repaint either.
  * EVT_FASTBOOT_TICK (3) with a new menu index repaints every valid row and
    highlights exactly the row whose stock index equals arg, including the 2
    extra rows xaga enables at runtime (indices 3 and 4).
  * The row block re-centres when the valid-entry count changes (3 <-> 5).
  * A selection pointing at an invalid entry highlights nothing.
  * Before the logo claim (drawn != 1) every tick declines (returns 0).

Usage:
    python verify/emu_fbui_xaga.py
Exit code 0 iff every case passes.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4,
)

from core.fbui_xaga import (  # noqa: E402
    API_BIO_CLOSE,
    API_BIO_OPEN,
    API_BIO_READ,
    API_BIO_WRITE,
    API_INFO,
    EVT_ISSUE_TICKET,
    EVT_REMOTE_CMD,
    POLICY_MAX_TICKET,
    PAL_AMBIENT,
    PAL_CLASSIC,
    FLAG_UI_CLASSIC,
    EXPDB_MAX_PAGES,
    EXPDB_PAGE_SIZE,
    EXPDB_RING_OFF,
    EXPDB_RING_SIZE,
    API_CUR_TIME,
    API_DISP_UPD,
    API_GD_PTR,
    API_MEMALIGN,
    API_UI_STATE,
    SEL_ANIM_FRAMES,
    SEL_ANIM_MS,
    AVB_OPS_VA,
    AVB_PRELOAD_VA,
    BOOT_PART_SIZE,
    BREADCRUMB_MAGIC,
    BREADCRUMB_OFF,
    C_ACCENT,
    C_BAND,
    C_BG,
    C_BOX,
    C_SEL_BOX,
    C_SEL_TEXT,
    C_TEXT,
    C_TITLE,
    EVT_FASTBOOT_BOOT,
    FB_STAGE_MAX,
    MENU_LABEL_OFF,
    MENU_TABLE_COUNT,
    MENU_TABLE_BIN,
    MENU_TABLE_STRIDE,
    MENU_TABLE_VA,
    MENU_VALID_OFF,
    MARK_ALLOC,
    MARK_BAD_ALLOC,
    MARK_BAD_ARG,
    MARK_BAD_MAGIC,
    MARK_COPIED,
    MARK_ENTER,
    MARK_INSTALLED,
    MARK_PRELOAD,
    MARK_STAGE_SIZE,
    STAGE_SCRATCH_OFF,
    UI_DRAWN_OFF,
    UI_SEL_OFF,
    build_fbui_xaga_module,
)
import core.mirror_xaga as MX  # noqa: E402
from core.profile_loader import load_profile  # noqa: E402

# The module reads the stock item table through an absolute VA; a wrong constant
# is an unmapped read (data abort) on device, so pin it against the mirror ALIAS.
assert MENU_TABLE_VA == MX.ALIAS + MENU_TABLE_BIN, (
    f"MENU_TABLE_VA {MENU_TABLE_VA:#x} != ALIAS + {MENU_TABLE_BIN:#x}"
)

# RAM fastboot-boot anchors: the slot module writes AvbOps+0x20 and sizes its
# staging buffer from the same facts the profile declares, so pin both against
# the mirror module and profiles/devices/xiaomi/xaga/fw/fix12.toml.
assert AVB_OPS_VA == MX.AVB_OPS_VA, f"AVB_OPS_VA {AVB_OPS_VA:#x} != mirror"
assert AVB_PRELOAD_VA == MX.AVB_PRELOAD_VA
assert MX.EVT_FASTBOOT_BOOT == EVT_FASTBOOT_BOOT
_XAGA_SYMS = {
    s["name"]: s
    for s in load_profile(
        ROOT / "profiles" / "devices" / "xiaomi" / "xaga" / "fw" / "fix12.toml"
    ).get("sym", [])
    if isinstance(s, dict) and "name" in s
}
assert _XAGA_SYMS["avb_ops"].get("addr") == (AVB_OPS_VA & 0xFFFFFFFF), (
    f"profile avb_ops {_XAGA_SYMS['avb_ops'].get('addr')} != {AVB_OPS_VA:#x}"
)
assert _XAGA_SYMS["fb_boot_stage_min"].get("addr") == BOOT_PART_SIZE, (
    f"profile fb_boot_stage_min != {BOOT_PART_SIZE:#x}"
)
assert _XAGA_SYMS["fb_boot_stage_max"].get("addr") == FB_STAGE_MAX, (
    f"profile fb_boot_stage_max != {FB_STAGE_MAX:#x}"
)
assert _XAGA_SYMS["expdb_part_size"].get("addr") == MX.EXPDB_PART_SIZE, (
    f"profile expdb_part_size != {MX.EXPDB_PART_SIZE:#x}"
)
# the expdb ring window is the trailing 2 MiB of the partition, with the 4 KiB
# `log_emmc_header` in its last page (measured on device)
assert EXPDB_RING_OFF + EXPDB_RING_SIZE == MX.EXPDB_PART_SIZE, (
    f"expdb window {EXPDB_RING_OFF + EXPDB_RING_SIZE:#x} != partition "
    f"{MX.EXPDB_PART_SIZE:#x}"
)
assert EXPDB_RING_SIZE == 0x200000 and EXPDB_MAX_PAGES == 32768, (
    f"expdb geometry {EXPDB_RING_SIZE:#x}/{EXPDB_MAX_PAGES} != 2 MiB window"
)

LABELS = (
    b"[Recovery    Mode]",
    b"[Fastboot    Mode]",
    b"[Normal      Mode]",
    b"[Normal      Boot +ftrace]",
    b"[Normal      Boot +initcall]",
)
LABEL_POOL = (MENU_TABLE_VA & ~0xFFF) + 0x2000   # strings, same page block

MODULE_BASE = 0x10000000
FB_BASE = 0x20000000
API_BASE = 0x30000000
GD_PTR_SLOT = API_BASE + 0x1000      # api.gd_ptr -> GD struct address
GD_STRUCT = API_BASE + 0x1100        # the GraphicDevice itself
UI_STATE = API_BASE + 0x1200
STACK = 0x40000000
STACK_SIZE = 0x10000
DISP_STUB = API_BASE + 0x2000        # disp_update stand-in (b .)
MEMALIGN_STUB = API_BASE + 0x2100    # memalign(boundary, size) stand-in
BIO_OPEN_STUB = API_BASE + 0x2200    # bio_open_by_label(name) stand-in
BIO_WRITE_STUB = API_BASE + 0x2300   # bio_write(dev, buf, off, len) stand-in
BIO_CLOSE_STUB = API_BASE + 0x2400   # bio_close(dev) stand-in
BIO_READ_STUB = API_BASE + 0x2500    # bio_read(dev, buf, off, len) stand-in
INFO_STUB = API_BASE + 0x2600        # fastboot_info(cstr) stand-in
CUR_TIME_STUB = API_BASE + 0x2700    # current_time() ms stand-in
EXPDB_PAGE0 = 0x70000000             # fake expdb ring page source
STAGE_BASE = 0x50000000              # fake heap for the staged boot image
STAGE_MAP = 0x40000
AVB_PAGE = AVB_PRELOAD_VA & ~0xFFF   # AvbOps `.data` page
DL_BASE = 0x60000000                 # fastboot download buffer stand-in
DL_MAP = 0x40000
# The slot loader passes arg (x4) as a full 64-bit pointer (a real LK stack
# address), so keep the pair above 4 GiB: a `mov w21, w4` truncation would
# then fault instead of passing unnoticed.
PAIR_BASE = 0x8000000000
SCRATCH = MODULE_BASE + STAGE_SCRATCH_OFF   # RW scratch after the RO+X arena

# Small staging bounds keep Unicorn memory tiny; the shipped module defaults
# (BOOT_PART_SIZE / FB_STAGE_MAX) are pinned against the profile above.
EMU_STAGE_MIN = 0x4000
EMU_STAGE_MAX = 0x10000

WIDTH = 1080
HEIGHT = 2460
POLICY_OFF = MX.POLICY_OFF           # work slot POLICY page offset (0x7F0000)
UI_POLICY_FLAGS_OFF = 0x34           # UiState.policy_flags (stamped by the loader)


class Emu:
    def __init__(self) -> None:
        self.module = build_fbui_xaga_module(
            "lk_a", stage_min=EMU_STAGE_MIN, stage_max=EMU_STAGE_MAX
        )
        self.disp_calls = 0
        self.disp_trace: list[tuple[int, ...]] = []      # probed pixels per disp
        self.disp_white: list[int] = []                  # C_SEL_TEXT hits per disp
        self.disp_points: tuple[tuple[int, int], ...] = ()
        self.now_ms = 0                                  # fake current_time()
        self.memalign_calls: list[tuple[int, int]] = []
        self.marks: list[tuple[int, int, int]] = []      # (offset, id, value)
        self.bio_opens: list[bytes] = []
        self.infos: list[str] = []                       # fastboot_info lines
        self.bio_reads: list[tuple[int, int, int]] = []  # (off, len, returned)
        self.expdb_page: bytes = b""                     # served page content
        self.policy_page: bytes = b""                    # served POLICY page
        self.policy_writes: list[tuple[int, bytes]] = []  # (off, data) for 32 B writes
        self.expdb_read_ret: int | None = None           # None = len(page)
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc = self.uc
        uc.mem_map(MODULE_BASE, 0x10000)
        uc.mem_write(MODULE_BASE, self.module)
        uc.mem_map(FB_BASE, (WIDTH * HEIGHT * 4 + 0xFFF) & ~0xFFF)
        uc.mem_map(API_BASE, 0x10000)
        uc.mem_map(STACK - STACK_SIZE, STACK_SIZE)
        uc.mem_map(SCRATCH & ~0xFFF, 0x2000)      # arena RW scratch
        uc.mem_map(AVB_PAGE, 0x1000)              # AvbOps struct page
        uc.mem_map(STAGE_BASE, STAGE_MAP)         # memalign results land here
        uc.mem_map(DL_BASE, DL_MAP)               # download buffer stand-in
        uc.mem_map(PAIR_BASE, 0x1000)             # &(dl_base, dl_size), above 4 GiB

        # GraphicsDevice (mtk_cfb.c:84): frameAddr/memSize/format/bpp/width/height
        # +0x00 frameAddr(u64), +0x08 memSize(u32), +0x0C format, +0x10 bpp,
        # +0x14 width, +0x18 height
        gd = struct.pack(
            "<QIIIII", FB_BASE, WIDTH * HEIGHT * 4, 3, 4, WIDTH, HEIGHT
        )
        uc.mem_write(GD_STRUCT, gd + b"\x00" * 8)
        uc.mem_write(GD_PTR_SLOT, struct.pack("<Q", GD_STRUCT))
        uc.mem_write(API_BASE + API_GD_PTR, struct.pack("<Q", GD_PTR_SLOT))
        uc.mem_write(API_BASE + API_DISP_UPD, struct.pack("<Q", DISP_STUB))
        uc.mem_write(API_BASE + API_UI_STATE, struct.pack("<Q", UI_STATE))
        uc.mem_write(API_BASE + API_MEMALIGN, struct.pack("<Q", MEMALIGN_STUB))
        uc.mem_write(API_BASE + API_BIO_OPEN, struct.pack("<Q", BIO_OPEN_STUB))
        uc.mem_write(API_BASE + API_BIO_WRITE, struct.pack("<Q", BIO_WRITE_STUB))
        uc.mem_write(API_BASE + API_BIO_CLOSE, struct.pack("<Q", BIO_CLOSE_STUB))
        uc.mem_write(API_BASE + API_BIO_READ, struct.pack("<Q", BIO_READ_STUB))
        uc.mem_write(API_BASE + API_INFO, struct.pack("<Q", INFO_STUB))
        uc.mem_write(API_BASE + API_CUR_TIME, struct.pack("<Q", CUR_TIME_STUB))
        uc.mem_map(EXPDB_PAGE0 & ~0xFFF, 0x2000)
        # AvbOps.get_preloaded_partition starts NULL, exactly like stock
        uc.mem_write(AVB_PRELOAD_VA, struct.pack("<Q", 0))
        # disp_update stub: infinite loop (we stop on the hook)
        uc.mem_write(DISP_STUB, struct.pack("<I", 0x14000000))
        # memalign / bio stubs: infinite loop, served by the code hooks below
        for stub in (MEMALIGN_STUB, BIO_OPEN_STUB, BIO_WRITE_STUB, BIO_CLOSE_STUB,
                     BIO_READ_STUB, INFO_STUB, CUR_TIME_STUB):
            uc.mem_write(stub, struct.pack("<I", 0x14000000))

        def on_code(u, address, size, _ud):
            if address == DISP_STUB:
                self.disp_calls += 1
                if self.disp_points:
                    fb = bytes(u.mem_read(FB_BASE, WIDTH * HEIGHT * 4))
                    self.disp_trace.append(tuple(
                        struct.unpack_from("<I", fb, (y * WIDTH + x) * 4)[0]
                        for x, y in self.disp_points
                    ))
                    self.disp_white.append(fb.count(struct.pack("<I", C_SEL_TEXT)))
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        def on_cur_time(u, address, size, _ud):
            self.now_ms += 5                     # 5 ms per read, monotonic
            u.reg_write(UC_ARM64_REG_X0, self.now_ms)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        def on_memalign(u, address, size, _ud):
            boundary = u.reg_read(UC_ARM64_REG_X0)
            nbytes = u.reg_read(UC_ARM64_REG_X1)
            self.memalign_calls.append((boundary, nbytes))
            u.reg_write(UC_ARM64_REG_X0, STAGE_BASE)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        def on_bio_open(u, address, size, _ud):
            name = u.reg_read(UC_ARM64_REG_X0)
            raw = bytearray()
            while True:
                b = bytes(u.mem_read(name + len(raw), 1))
                if b == b"\x00":
                    break
                raw += b
            self.bio_opens.append(bytes(raw))
            u.reg_write(UC_ARM64_REG_X0, 0x1234)     # fake bdev handle
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        def on_bio_write(u, address, size, _ud):
            buf = u.reg_read(UC_ARM64_REG_X1)
            off = u.reg_read(UC_ARM64_REG_X2)
            nbytes = u.reg_read(UC_ARM64_REG_X3)
            rec = bytes(u.mem_read(buf, nbytes))
            if nbytes == 32:
                self.policy_writes.append((off, rec))
            if nbytes == 16:
                magic, mid, val = struct.unpack("<IIQ", rec)
                if magic == BREADCRUMB_MAGIC:
                    self.marks.append((off, mid, val))
            u.reg_write(UC_ARM64_REG_X0, nbytes)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        def on_bio_close(u, address, size, _ud):
            u.reg_write(UC_ARM64_REG_X0, 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        def on_bio_read(u, address, size, _ud):
            buf = u.reg_read(UC_ARM64_REG_X1)
            off = u.reg_read(UC_ARM64_REG_X2)
            nbytes = u.reg_read(UC_ARM64_REG_X3)
            page = self.policy_page if off == POLICY_OFF else self.expdb_page
            n = min(nbytes, len(page))
            if n:
                u.mem_write(buf, page[:n])
            ret = n if self.expdb_read_ret is None else self.expdb_read_ret
            self.bio_reads.append((off, nbytes, ret))
            u.reg_write(UC_ARM64_REG_X0, ret)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        def on_info(u, address, size, _ud):
            p = u.reg_read(UC_ARM64_REG_X0)
            raw = bytearray()
            while True:
                b = bytes(u.mem_read(p + len(raw), 1))
                if b == b"\x00":
                    break
                raw += b
            self.infos.append(bytes(raw).decode("latin-1"))
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        uc.hook_add(UC_HOOK_CODE, on_code, begin=DISP_STUB, end=DISP_STUB + 3)
        uc.hook_add(
            UC_HOOK_CODE, on_memalign, begin=MEMALIGN_STUB, end=MEMALIGN_STUB + 3
        )
        uc.hook_add(UC_HOOK_CODE, on_bio_open, begin=BIO_OPEN_STUB, end=BIO_OPEN_STUB + 3)
        uc.hook_add(UC_HOOK_CODE, on_bio_write, begin=BIO_WRITE_STUB, end=BIO_WRITE_STUB + 3)
        uc.hook_add(UC_HOOK_CODE, on_bio_close, begin=BIO_CLOSE_STUB, end=BIO_CLOSE_STUB + 3)
        uc.hook_add(UC_HOOK_CODE, on_bio_read, begin=BIO_READ_STUB, end=BIO_READ_STUB + 3)
        uc.hook_add(UC_HOOK_CODE, on_info, begin=INFO_STUB, end=INFO_STUB + 3)
        uc.hook_add(
            UC_HOOK_CODE, on_cur_time, begin=CUR_TIME_STUB, end=CUR_TIME_STUB + 3
        )

        # ui_state initial: stale DRAM, no sel/drawn
        self.set_ui(sel=0xA5, drawn=0xFF)

        # stock boot_menu_select item table (5 rows) + label strings
        uc.mem_map(MENU_TABLE_VA & ~0xFFF, 0x4000)
        pool = b""
        self.label_va: list[int] = []
        for text in LABELS:
            self.label_va.append(LABEL_POOL + len(pool))
            pool += text + b"\x00"
        uc.mem_write(LABEL_POOL, pool)
        self.set_table(valid=(1, 1, 1, 0, 0))

    def set_table(self, valid: tuple[int, ...]) -> None:
        """Write the 5 stock item rows; ``valid`` sets each +0x18 valid byte."""
        assert len(valid) == MENU_TABLE_COUNT
        blob = bytearray(MENU_TABLE_COUNT * MENU_TABLE_STRIDE)
        for i in range(MENU_TABLE_COUNT):
            off = i * MENU_TABLE_STRIDE
            struct.pack_into("<I", blob, off, i)
            struct.pack_into("<Q", blob, off + MENU_LABEL_OFF, self.label_va[i])
            blob[off + MENU_VALID_OFF] = valid[i]
        self.valid = tuple(valid)
        self.uc.mem_write(MENU_TABLE_VA, bytes(blob))

    def set_ui(self, sel: int, drawn: int, flags: int = 0) -> None:
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, UI_SEL_OFF, sel)
        struct.pack_into("<I", ui, UI_DRAWN_OFF, drawn)
        struct.pack_into("<I", ui, UI_POLICY_FLAGS_OFF, flags)
        self.uc.mem_write(UI_STATE, bytes(ui))

    def ui_word(self, off: int) -> int:
        return struct.unpack("<I", self.uc.mem_read(UI_STATE + off, 4))[0]

    def call(self, event: int, arg: int) -> int:
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_X0, MODULE_BASE)          # slot_base
        uc.reg_write(UC_ARM64_REG_X1, len(self.module))     # slot_len
        uc.reg_write(UC_ARM64_REG_X2, API_BASE)             # &L1ApiTable
        uc.reg_write(UC_ARM64_REG_X3, event)
        uc.reg_write(UC_ARM64_REG_X4, arg)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x200)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(MODULE_BASE, STACK - 0x1000, count=200_000_000)
        return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    # ---- RAM fastboot boot helpers -------------------------------------
    def set_dl(self, data: bytes) -> int:
        """Place `data` in the fake download buffer; return &(dl_base, dl_size)."""
        self.uc.mem_write(DL_BASE, data)
        self.uc.mem_write(PAIR_BASE, struct.pack("<QQ", DL_BASE, len(data)))
        return PAIR_BASE

    def avb_preload_field(self) -> int:
        return struct.unpack("<Q", self.uc.mem_read(AVB_PRELOAD_VA, 8))[0]

    def scratch_state(self) -> tuple[int, int, int]:
        raw = bytes(self.uc.mem_read(SCRATCH, 0x18))
        return struct.unpack("<QQQ", raw)

    def call_preload(self, name: bytes, num_bytes: int) -> tuple[int, int, int]:
        """Call the installed get_preloaded_partition(); (ret, out_ptr, out_num)."""
        fn = self.avb_preload_field()
        if not fn:
            raise AssertionError("AvbOps.get_preloaded_partition not installed")
        uc = self.uc
        name_va = API_BASE + 0x3000
        out_ptr_va = API_BASE + 0x3100
        out_num_va = API_BASE + 0x3110
        uc.mem_write(name_va, name + b"\x00")
        uc.mem_write(out_ptr_va, b"\xff" * 8)
        uc.mem_write(out_num_va, b"\xff" * 8)
        uc.reg_write(UC_ARM64_REG_X0, 0)              # ops (unused)
        uc.reg_write(UC_ARM64_REG_X1, name_va)
        uc.reg_write(UC_ARM64_REG_X2, num_bytes)
        uc.reg_write(UC_ARM64_REG_X3, out_ptr_va)
        uc.reg_write(UC_ARM64_REG_X4, out_num_va)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x200)
        uc.reg_write(UC_ARM64_REG_LR, STACK - 0x1000)
        uc.emu_start(fn, STACK - 0x1000, count=100_000)
        ret = uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
        out_ptr = struct.unpack("<Q", uc.mem_read(out_ptr_va, 8))[0]
        out_num = struct.unpack("<Q", uc.mem_read(out_num_va, 8))[0]
        return ret, out_ptr, out_num

    def trace_disp(self, points: tuple[tuple[int, int], ...]) -> None:
        """Probe `points` at every disp_update; results land in disp_trace.

        When points are given, every disp_update also records how many bytes of
        the highlighted-label colour are on screen (disp_white), which is how
        the animation proves that no bright text ever travels across the menu.
        """
        self.disp_points = tuple(points)
        self.disp_trace = []
        self.disp_white = []

    def px(self, x: int, y: int) -> int:
        off = (y * WIDTH + x) * 4
        return struct.unpack("<I", self.uc.mem_read(FB_BASE + off, 4))[0]
    def count(self, colour: int) -> int:
        fb = bytes(self.uc.mem_read(FB_BASE, WIDTH * HEIGHT * 4))
        word = struct.pack("<I", colour)
        n = 0
        pos = 0
        while True:
            pos = fb.find(word, pos)
            if pos < 0:
                break
            if pos % 4 == 0:
                n += 1
            pos += 1
        return n


def row_probe_points(emu: Emu) -> list[tuple[int, int]]:
    """Points inside each *valid* item box, clear of glyph pixels (left inset)."""
    margin = WIDTH >> 4
    box_h = HEIGHT >> 4
    step = HEIGHT >> 3
    n = sum(1 for v in emu.valid if v)
    block_h = (n - 1) * step + box_h
    y0 = (HEIGHT >> 1) - (block_h >> 1)
    return [(margin + 8, y0 + i * step + box_h // 2) for i in range(n)]


def box_count_ok(emu: Emu) -> bool:
    """Exactly one valid row carries the highlight colour."""
    box_area = (WIDTH - 2 * (WIDTH >> 4)) * (HEIGHT >> 4)
    n = emu.count(C_SEL_BOX)
    return int(box_area * 0.5) < n <= box_area


def main() -> int:
    failures: list[str] = []
    emu = Emu()
    n = len(emu.module)

    # 1. EVT_EARLY_INIT: brand badge overlay only -- returns 0, never clears the
    #    screen, leaves ui_state alone, refreshes the display once
    if emu.call(1, 0) != 0:
        failures.append("early init must return 0")
    if emu.disp_calls != 1:
        failures.append(f"early init disp_update count {emu.disp_calls} != 1")
    if emu.ui_word(UI_DRAWN_OFF) != 0xFF:
        failures.append("early init must not touch ui_state")
    margin = WIDTH >> 4
    y0 = HEIGHT - (HEIGHT >> 3)
    if emu.px(0, 0) != 0:
        failures.append(f"early init must not clear the screen (px0,0={emu.px(0, 0):#x})")
    if emu.px(margin + 4, y0 + 40) != C_BAND:
        failures.append(f"badge body {emu.px(margin + 4, y0 + 40):#x} != {C_BAND:#x}")
    if emu.px(margin + 4, y0 + 1) != C_ACCENT:
        failures.append(f"badge accent bar {emu.px(margin + 4, y0 + 1):#x}")
    if emu.count(C_TITLE) == 0:
        failures.append("badge brand text not drawn")
    if emu.count(C_BG) != 0:
        failures.append("early init must not fill the background")
    emu.disp_calls = 0

    # 2. tick before the logo claim declines
    emu.set_ui(sel=0, drawn=0)
    if emu.call(3, 1) != 0 or emu.disp_calls != 0:
        failures.append("tick before logo must decline")
    emu.set_ui(sel=0, drawn=0)

    # 3. logo claims, draws one row per valid stock entry, calls disp_update once
    if emu.call(2, 0) != 1:
        failures.append("logo must return 1 (claim)")
    if emu.disp_calls != 1:
        failures.append(f"logo disp_update count {emu.disp_calls} != 1")
    if emu.ui_word(UI_SEL_OFF) != 0 or emu.ui_word(UI_DRAWN_OFF) != 1:
        failures.append("logo must set sel=0 drawn=1")

    band_y = HEIGHT >> 3
    if emu.px(0, 0) != C_BAND:
        failures.append(f"header band pixel {emu.px(0, 0):#x}")
    if emu.px(WIDTH - 1, band_y) != C_ACCENT:
        failures.append(f"accent line pixel {emu.px(WIDTH - 1, band_y):#x}")

    rows = row_probe_points(emu)          # 3 valid rows by default
    if len(rows) != 3:
        failures.append(f"expected 3 valid rows, got {len(rows)}")
    for i, pt in enumerate(rows):
        want = C_SEL_BOX if i == 0 else C_BOX
        if emu.px(*pt) != want:
            failures.append(f"row{i} box {emu.px(*pt):#x} != {want:#x}")
    if emu.count(C_SEL_TEXT) == 0:
        failures.append("selected label text not drawn")
    if emu.count(C_TEXT) == 0:
        failures.append("unselected label text not drawn")

    # 4. poll tick (arg>=0x100) keeps the claim but does not repaint
    if emu.call(3, 0x103) != 1:
        failures.append("poll tick must return 1 when claimed")
    if emu.disp_calls != 1:
        failures.append("poll tick must not repaint")

    # 5. same menu index -> no repaint
    if emu.call(3, 0) != 1 or emu.disp_calls != 1:
        failures.append("unchanged menu index must not repaint")

    # 6. new menu index repaints one highlighted row inside the block
    if emu.call(3, 1) != 1:
        failures.append("menu index change must return 1")
    if emu.disp_calls != 1 + SEL_ANIM_FRAMES + 1:
        failures.append(
            f"menu index change disp_update count {emu.disp_calls} != "
            f"{1 + SEL_ANIM_FRAMES + 1} (slide frames + settle)"
        )
    if emu.ui_word(UI_SEL_OFF) != 1:
        failures.append("menu index change must store sel=1")
    if emu.px(*rows[1]) != C_SEL_BOX or emu.px(*rows[0]) != C_BOX:
        failures.append("sel=1 must move the highlight exactly one row")
    if not box_count_ok(emu):
        failures.append(f"highlighted area {emu.count(C_SEL_BOX)} not a single box")

    # 6b. a selection change must touch only the two affected rows: compare the
    #     framebuffer before/after and require the diff to stay inside the item
    #     block (never the header band or the footer strip).
    before = bytes(emu.uc.mem_read(FB_BASE, WIDTH * HEIGHT * 4))
    bg_pixels = emu.count(C_BG)
    calls = emu.disp_calls
    if emu.call(3, 2) != 1:
        failures.append("sel=2 must return 1")
    after = bytes(emu.uc.mem_read(FB_BASE, WIDTH * HEIGHT * 4))
    if emu.disp_calls != calls + SEL_ANIM_FRAMES + 1:
        failures.append(
            f"sel change disp_update count {emu.disp_calls - calls} != "
            f"{SEL_ANIM_FRAMES + 1}"
        )
    rows_all = row_probe_points(emu)
    box_h = HEIGHT >> 4
    top = min(rows_all[1][1], rows_all[2][1]) - box_h // 2 - 1
    bottom = max(rows_all[1][1], rows_all[2][1]) + box_h // 2 + 1
    diff_bytes = 0
    for y in range(HEIGHT):
        row_off = y * WIDTH * 4
        if before[row_off:row_off + WIDTH * 4] != after[row_off:row_off + WIDTH * 4]:
            if y < top or y > bottom:
                failures.append(f"sel change repainted row y={y} outside the block")
                break
            diff_bytes += 1
    span = (HEIGHT >> 3) + box_h          # swept capsule between two rows
    if diff_bytes > span + 4:
        failures.append(
            f"sel change touched {diff_bytes} rows, expected <= {span} (sweep span)"
        )
    if emu.count(C_BG) != bg_pixels:
        failures.append("animated sel change must not repaint the background")
    if emu.call(3, 2) != 1:
        failures.append("repeat sel=2 must stay claimed")

    # 7. third row, then back to the first (wrap-around index 0)
    if emu.call(3, 0) != 1:
        failures.append("sel 2 -> 0 wrap repaint must return 1")
    if emu.px(*rows[0]) != C_SEL_BOX or emu.px(*rows[2]) != C_BOX:
        failures.append("sel back to 0 must restore the first row highlight")

    # 8. xaga enables rows 3/4 at runtime: a full repaint (logo) re-lays out
    #    5 rows; a later selection change only repaints the two moved rows.
    emu.set_table(valid=(1, 1, 1, 1, 1))
    if emu.call(2, 0) != 1:
        failures.append("logo repaint with 5 rows must claim")
    rows5 = row_probe_points(emu)
    if len(rows5) != 5:
        failures.append(f"expected 5 valid rows, got {len(rows5)}")
    for i, pt in enumerate(rows5):
        want = C_SEL_BOX if i == 0 else C_BOX
        if emu.px(*pt) != want:
            failures.append(f"5-row: row{i} box {emu.px(*pt):#x} != {want:#x}")
    if emu.call(3, 3) != 1:
        failures.append("sel=3 (runtime row) must return 1")
    if emu.px(*rows5[3]) != C_SEL_BOX or emu.px(*rows5[0]) != C_BOX:
        failures.append("sel=3 must move the highlight to row 3 only")
    if not box_count_ok(emu):
        failures.append("5-row: highlight must still be a single box")

    # 9. fifth row, then check the untouched rows kept their pixels
    if emu.call(3, 4) != 1 or emu.px(*rows5[4]) != C_SEL_BOX:
        failures.append("sel=4 must highlight the fifth row")
    if emu.px(*rows5[3]) != C_BOX:
        failures.append("sel=4 must clear row 3")

    # 10. shrinking back to 3 rows needs a full repaint; it re-centres and
    #     clears the rows that no longer exist
    emu.set_table(valid=(1, 1, 1, 0, 0))
    old_bottom = rows5[4]
    if emu.call(2, 0) != 1:
        failures.append("logo repaint with 3 rows must claim")
    rows3 = row_probe_points(emu)
    for i, pt in enumerate(rows3):
        want = C_SEL_BOX if i == 0 else C_BOX
        if emu.px(*pt) != want:
            failures.append(f"3-row again: row{i} box {emu.px(*pt):#x} != {want:#x}")
    if emu.px(*old_bottom) == C_BOX:
        failures.append("previous 5th-row box must be cleared")
    if emu.call(3, 1) != 1 or emu.px(*rows3[1]) != C_SEL_BOX:
        failures.append("3-row: sel=1 must highlight the second row")

    # 11. selection pointing at an invalid entry highlights nothing
    if emu.call(3, 3) != 1:
        failures.append("sel=3 with row 3 invalid must still return 1")
    if emu.count(C_SEL_BOX) != 0:
        failures.append("invalid selection must not highlight any row")

    # 11b. a selection change animates: the highlight capsule slides frame by
    #      frame from the old row to the new row -- it covers the old row on the
    #      first frame, crosses the gap in between and settles on the new row;
    #      one disp_update per frame, paced by current_time(), never a full
    #      background repaint and never both rows at once.
    if emu.call(2, 0) != 1:
        failures.append("logo repaint before the animation case must claim")
    r0 = rows3[0][1]
    r1 = rows3[1][1]
    x_in = (WIDTH >> 4) + 8
    # one lit glyph pixel from each endpoint row's label: the slide must leave
    # both untouched (the capsule passes BEHIND the text, letters never move).
    # Row 0 is the currently selected one, so it samples its C_SEL_TEXT label;
    # row 1 is static and samples C_TEXT.
    glyph = []
    ink = (C_SEL_TEXT, C_TEXT)
    for i, pt in enumerate((rows3[0], rows3[1])):
        band_top = pt[1] - (HEIGHT >> 4) // 2 + 60
        found = None
        for y in range(band_top, band_top + 32):
            for x in range(WIDTH >> 4, WIDTH - (WIDTH >> 4)):
                if emu.px(x, y) == ink[i]:
                    found = (x, y)
                    break
            if found:
                break
        if found is None:
            failures.append(f"no label glyph pixel found near row y={pt[1]}")
            found = (x_in, band_top)
        glyph.append(found)
    pts = ((x_in, r0), (x_in, (r0 + r1) // 2), (x_in, r1), glyph[0], glyph[1])
    emu.trace_disp(pts)
    t_ms = emu.now_ms
    bg_before = emu.count(C_BG)
    if emu.call(3, 1) != 1:
        failures.append("animated sel 0 -> 1 must return 1")
    tr = list(emu.disp_trace)
    white = list(emu.disp_white)
    emu.trace_disp(())
    if len(tr) != SEL_ANIM_FRAMES + 1:
        failures.append(
            f"animation disp_update count {len(tr)} != {SEL_ANIM_FRAMES + 1}"
        )
    else:
        if tr[0][0] != C_SEL_BOX:
            failures.append(f"first frame must still cover the old row {tr[0]}")
        if not any(f[1] == C_SEL_BOX for f in tr[:-1]):
            failures.append("no intermediate frame covered the gap between the rows")
        if tr[-1][2] != C_SEL_BOX or tr[-1][0] != C_BOX:
            failures.append(f"last frame must settle on the new row {tr[-1]}")
        if any(f[0] == C_SEL_BOX and f[2] == C_SEL_BOX for f in tr):
            failures.append("capsule must never cover both rows at once")
        # the labels are static: no highlighted-label pixel on screen while the
        # capsule travels, and both glyph probes keep their static colour
        if any(n for n in white[:-1]):
            failures.append(
                f"highlighted label text drawn during the slide: {white[:-1]}"
            )
        if not white[-1]:
            failures.append("settled frame must draw the highlighted label")
        if any(f[3] != C_TEXT for f in tr[:-1]):
            failures.append(
                f"old row label changed during the slide (it must stay put): "
                f"{[hex(v) for v in (f[3] for f in tr)]}"
            )
        if any(f[4] != C_TEXT for f in tr[:-1]):
            failures.append(
                f"new row label changed during the slide (it must stay put): "
                f"{[hex(v) for v in (f[4] for f in tr)]}"
            )
        if tr[-1][3] != C_TEXT or tr[-1][4] != C_SEL_TEXT:
            failures.append(f"settled labels wrong: {tr[-1][3]:#x}/{tr[-1][4]:#x}")
    spent = emu.now_ms - t_ms
    if spent < SEL_ANIM_MS * SEL_ANIM_FRAMES:
        failures.append(
            f"animation ran {spent} ms, expected >= {SEL_ANIM_MS * SEL_ANIM_FRAMES}"
        )
    if spent > SEL_ANIM_MS * SEL_ANIM_FRAMES + 120:
        failures.append(f"animation overran the frame budget ({spent} ms)")
    if emu.count(C_BG) != bg_before:
        failures.append("animation must not repaint the background")

    # 11. EVT_BOOT_BANNER (4) repaints the badge overlay on a stock warning screen
    emu.set_ui(sel=0, drawn=1)
    calls = emu.disp_calls
    far_before = emu.px(WIDTH - 1, 2000)
    if emu.call(4, 0) != 0:
        failures.append("boot banner event must return 0")
    if emu.disp_calls != calls + 1:
        failures.append("boot banner event must refresh the display once")
    if emu.px(margin + 4, y0 + 40) != C_BAND or emu.px(margin + 4, y0 + 1) != C_ACCENT:
        failures.append("boot banner event must repaint the badge")
    if emu.px(WIDTH - 1, 2000) != far_before:
        failures.append("boot banner event must leave the rest of the screen alone")

    # 12. unknown events decline (EVT 0/8+ have no handler; evt 5 = RAM boot is
    #     covered in case 13, evt 6 = ticket and evt 7 = remote diag below)
    for evt in (0, 8, 9, 0xFF):
        if emu.call(evt, 0) != 0:
            failures.append(f"unknown event {evt} must decline")

    # 13. EVT_FASTBOOT_BOOT (5): stage the downloaded boot image for AVB
    # The slot loader passes arg in x4 as a full 64-bit value (a stack pointer on
    # device). Entry used to do `mov w21, w4`, which truncated it to 32 bits and
    # faulted on the first `ldp [x21]` -- pin the 64-bit form in the bytes.
    head = bytes(emu.module[:0x60])
    words = [struct.unpack_from("<I", head, i)[0] for i in range(0, len(head), 4)]
    if 0x2A0403F5 in words:                     # mov w21, w4
        failures.append("entry truncates arg with `mov w21, w4`")
    if 0xAA0403F5 not in words:                 # mov x21, x4
        failures.append("entry must save arg with `mov x21, x4`")
    if emu.avb_preload_field() != 0:
        failures.append("AvbOps.get_preloaded_partition must start NULL")
    # 13a. decline paths stage nothing, allocate nothing and leave AvbOps alone
    if emu.call(EVT_FASTBOOT_BOOT, 0) != 0:
        failures.append("EVT5 with a NULL arg pointer must decline")
    if emu.call(EVT_FASTBOOT_BOOT, emu.set_dl(b"x" * 0x800)) != 0:
        failures.append("EVT5 with dl_size < 0x1000 must decline")
    if emu.call(EVT_FASTBOOT_BOOT, emu.set_dl(b"XXXX" + b"\x00" * 0x2000)) != 0:
        failures.append("EVT5 with a non-ANDROID! header must decline")
    if emu.call(
        EVT_FASTBOOT_BOOT, emu.set_dl(b"ANDR" + b"\x00" * (EMU_STAGE_MAX + 0x1000))
    ) != 0:
        failures.append("EVT5 above stage_max must decline")
    if emu.memalign_calls:
        failures.append("declined EVT5 must not call memalign")
    if emu.avb_preload_field() != 0:
        failures.append("declined EVT5 must leave AvbOps untouched")
    # every decision leaves a breadcrumb on the work slot (crash forensics)
    got_decline = [(mid, val) for _off, mid, val in emu.marks]
    want_decline = [
        (MARK_BAD_ARG, 0),                 # NULL arg pointer
        (MARK_BAD_ARG, 0),                 # dl_size < 0x1000
        (MARK_ENTER, 0x2004),              # "XXXX" + 0x2000 zeros
        (MARK_BAD_MAGIC, 0),
        (MARK_ENTER, 0x11004),             # "ANDR" but above stage_max
        (MARK_BAD_ALLOC, 0),
    ]
    if got_decline != want_decline:
        failures.append(f"decline breadcrumbs {got_decline} != {want_decline}")
    if any(off != BREADCRUMB_OFF for off, _mid, _val in emu.marks):
        failures.append("breadcrumb offset must be BREADCRUMB_OFF")
    if emu.bio_opens != [b"lk_a"] * len(emu.marks):
        failures.append(f"breadcrumb bio_open names -> {emu.bio_opens}")

    # 13b. accept path: odd-sized image -> stage_min buffer, copy + zero tail,
    #      state parked in the arena RW scratch, AvbOps+0x20 installed
    payload = b"ANDR" + bytes((i * 7 + 3) & 0xFF for i in range(0x1201 - 4))
    disp_before_boot = emu.disp_calls
    emu.marks.clear()
    if emu.call(EVT_FASTBOOT_BOOT, emu.set_dl(payload)) != 1:
        failures.append("EVT5 with a valid ANDROID! image must claim (return 1)")
    if emu.memalign_calls != [(0x1000, EMU_STAGE_MIN)]:
        failures.append(f"memalign arguments {emu.memalign_calls} not "
                        f"[(0x1000, {EMU_STAGE_MIN:#x})]")
    staged = bytes(emu.uc.mem_read(STAGE_BASE, EMU_STAGE_MIN))
    if staged[: len(payload)] != payload:
        failures.append("staged bytes do not match the download buffer")
    if staged[len(payload):] != b"\x00" * (EMU_STAGE_MIN - len(payload)):
        failures.append("stage tail past dl_size must be zero-filled")
    if emu.scratch_state() != (STAGE_BASE, len(payload), EMU_STAGE_MIN):
        failures.append(f"scratch state {emu.scratch_state()} wrong")
    preload_va = emu.avb_preload_field()
    if not (MODULE_BASE <= preload_va < MODULE_BASE + n):
        failures.append(f"AvbOps.get_preloaded_partition {preload_va:#x} not in "
                        "the module")
    if emu.disp_calls != disp_before_boot:
        failures.append("EVT5 must not repaint")
    got_marks = [(mid, val) for _off, mid, val in emu.marks]
    want_marks = [
        (MARK_ENTER, len(payload)),
        (MARK_STAGE_SIZE, EMU_STAGE_MIN),
        (MARK_ALLOC, STAGE_BASE),
        (MARK_COPIED, STAGE_BASE),
        (MARK_INSTALLED, preload_va),
    ]
    if got_marks != want_marks:
        failures.append(f"stage breadcrumbs {got_marks} != {want_marks}")

    # 13c. get_preloaded_partition(): boot/boot_a/boot_b get the staged buffer
    #      with the full requested size; everything else falls back to flash
    for name in (b"boot", b"boot_a", b"boot_b"):
        emu.marks.clear()
        ret, out_ptr, out_num = emu.call_preload(name, EMU_STAGE_MIN)
        if (ret, out_ptr, out_num) != (0, STAGE_BASE, EMU_STAGE_MIN):
            failures.append(
                f"preload({name!r}) -> {(ret, out_ptr, out_num)}, expected "
                f"(0, {STAGE_BASE:#x}, {EMU_STAGE_MIN:#x})"
            )
        if [(m, v) for _o, m, v in emu.marks] != [(MARK_PRELOAD, EMU_STAGE_MIN)]:
            failures.append(f"preload({name!r}) breadcrumbs -> {emu.marks}")
    emu.marks.clear()
    for name in (b"vendor_boot_a", b"bootx", b"boot_ab", b"vendor", b"vbmeta"):
        ret, out_ptr, out_num = emu.call_preload(name, EMU_STAGE_MIN)
        if (ret, out_ptr, out_num) != (0, 0, 0):
            failures.append(f"preload({name!r}) must decline cleanly, "
                            f"got {(ret, out_ptr, out_num)}")
    if emu.marks:
        failures.append(f"non-boot preload must not mark -> {emu.marks}")
    # a request we cannot satisfy is a hard error, never a silent flash fallback
    ret, out_ptr, out_num = emu.call_preload(b"boot_a", EMU_STAGE_MIN + 1)
    if (ret, out_ptr, out_num) != (2, 0, 0):
        failures.append(f"oversized preload must return AVB_IO_RESULT_ERROR_IO, "
                        f"got {(ret, out_ptr, out_num)}")

    # 13d. an image larger than stage_min grows the buffer (aligned up to 4 KiB)
    big = b"ANDR" + b"\x5a" * (0x5000 - 4)
    emu.memalign_calls.clear()
    if emu.call(EVT_FASTBOOT_BOOT, emu.set_dl(big)) != 1:
        failures.append("EVT5 with a large image must claim")
    if emu.memalign_calls != [(0x1000, 0x5000)]:
        failures.append(f"large-image memalign {emu.memalign_calls} != [(0x1000, 0x5000)]")
    if emu.scratch_state() != (STAGE_BASE, len(big), 0x5000):
        failures.append(f"large-image scratch {emu.scratch_state()} wrong")
    ret, out_ptr, out_num = emu.call_preload(b"boot_a", 0x5000)
    if (ret, out_ptr, out_num) != (0, STAGE_BASE, 0x5000):
        failures.append(f"large-image preload -> {(ret, out_ptr, out_num)}")

    # 14. EVT_REMOTE_CMD (7): PING / STATUS / UI_STATE / expdb page
    emu.infos.clear(); emu.bio_reads.clear(); emu.bio_opens.clear()
    if emu.call(EVT_REMOTE_CMD, 1) != 1 or emu.infos != ["REMOTE:PONG_A64"]:
        failures.append(f"remote ping -> {emu.infos}")
    if emu.bio_opens:
        failures.append("remote ping must not open any block device")
    emu.infos.clear()
    if emu.call(EVT_REMOTE_CMD, 3) != 1 or emu.infos != ["REMOTE:STATUS_A64"]:
        failures.append(f"remote status -> {emu.infos}")

    # UI_STATE mirrors the drawn low nibble (2=Ambient, 1=Classic, else NONE)
    for drawn, want in ((2, "UI:AMBIENT_OK"), (1, "UI:CLASSIC_OK"),
                        (0, "UI:NONE"), (0xF3, "UI:NONE")):
        emu.infos.clear()
        emu.set_ui(sel=0, drawn=drawn)
        if emu.call(EVT_REMOTE_CMD, 4) != 1 or emu.infos != [want]:
            failures.append(f"remote ui drawn={drawn:#x} -> {emu.infos}")
    emu.set_ui(sel=0, drawn=1)

    # unknown sub-commands decline (never answer okay)
    for cmd in (0, 2, 5, 0x2000, 0xFFFFFFFF):
        emu.infos.clear()
        if emu.call(EVT_REMOTE_CMD, cmd) != 0 or emu.infos:
            failures.append(f"remote cmd {cmd:#x} must decline -> {emu.infos}")

    # expdb page: 64 B from ring offset EXPDB_RING_OFF + page*64, sanitised
    emu.expdb_page = bytes(range(0x20, 0x60))          # all printable
    emu.bio_reads.clear(); emu.infos.clear(); emu.bio_opens.clear()
    if emu.call(EVT_REMOTE_CMD, 0x100) != 1:
        failures.append("remote expdb page 0 must claim")
    if emu.bio_reads != [(EXPDB_RING_OFF, 64, 64)]:
        failures.append(f"remote expdb page 0 read {emu.bio_reads}")
    if emu.infos != [bytes(range(0x20, 0x60)).decode("latin-1")]:
        failures.append(f"remote expdb page 0 text {emu.infos}")
    if emu.bio_opens != [b"expdb"]:
        failures.append(f"remote expdb must open `expdb`, got {emu.bio_opens}")

    # page index is honoured, and non-printables become '.'
    emu.expdb_page = bytes([0x00, 0x41, 0x0a, 0x7e, 0x7f, 0x80, 0x1f, 0x42]) + b"." * 56
    emu.bio_reads.clear(); emu.infos.clear()
    if emu.call(EVT_REMOTE_CMD, 0x100 + 7) != 1:
        failures.append("remote expdb page 7 must claim")
    if emu.bio_reads != [(EXPDB_RING_OFF + 7 * 64, 64, 64)]:
        failures.append(f"remote expdb page 7 offset {emu.bio_reads}")
    if emu.infos != [".A.~...B" + "." * 56]:
        failures.append(f"remote expdb sanitise -> {emu.infos}")

    # bounds: the last page is accepted, one past it declines without any I/O
    emu.expdb_page = b"L" * 64
    emu.bio_reads.clear(); emu.infos.clear()
    last = EXPDB_MAX_PAGES - 1
    if emu.call(EVT_REMOTE_CMD, 0x100 + last) != 1:
        failures.append("remote expdb last page must claim")
    if emu.bio_reads != [(EXPDB_RING_OFF + last * 64, 64, 64)]:
        failures.append(f"remote expdb last page offset {emu.bio_reads}")
    emu.bio_reads.clear(); emu.infos.clear()
    if emu.call(EVT_REMOTE_CMD, 0x100 + EXPDB_MAX_PAGES) != 0 or emu.bio_reads:
        failures.append("remote expdb past-the-end page must decline with no I/O")

    # short read / read error / bio_open failure all decline
    emu.expdb_page = b"S" * 16
    emu.bio_reads.clear(); emu.infos.clear()
    if emu.call(EVT_REMOTE_CMD, 0x100) != 1 or emu.infos != ["S" * 16]:
        failures.append(f"remote expdb short read -> {emu.infos}")
    emu.expdb_read_ret = -1
    emu.infos.clear()
    if emu.call(EVT_REMOTE_CMD, 0x100) != 0 or emu.infos:
        failures.append("remote expdb read error must decline")
    emu.expdb_read_ret = None
    emu.expdb_page = b""
    emu.infos.clear()
    if emu.call(EVT_REMOTE_CMD, 0x100) != 0 or emu.infos:
        failures.append("remote expdb zero-byte read must decline")

    # 15. EVT_ISSUE_TICKET (6): fail-closed read-verify-increment-write of POLICY
    from core.policy import encode_policy, decode_policy
    emu.policy_writes.clear(); emu.infos.clear(); emu.bio_opens.clear()

    # 15a. valid POLICY with ticket 2 -> 3, page written back with a fresh CRC
    emu.policy_page = encode_policy(flags=0x301, active_slot=1, boot_ticket=2)
    if emu.call(EVT_ISSUE_TICKET, 2) != 1:
        failures.append("ticket: valid POLICY must claim")
    if len(emu.policy_writes) != 1:
        failures.append(f"ticket: expected one write, got {emu.policy_writes}")
    else:
        off, data = emu.policy_writes[0]
        dec = decode_policy(data)
        if off != POLICY_OFF:
            failures.append(f"ticket: wrote to {off:#x}, want {POLICY_OFF:#x}")
        elif not dec["valid"] or dec["boot_ticket"] != 3:
            failures.append(f"ticket: written page {dec}")
        elif dec["flags"] != 0x301:
            failures.append(f"ticket: flags clobbered -> {dec['flags']:#x}")
    if emu.bio_opens != [b"lk_a"]:
        failures.append(f"ticket: must open the work slot, got {emu.bio_opens}")

    # 15b. saturation at POLICY_MAX_TICKET (no wrap-around)
    emu.policy_page = encode_policy(flags=0x301, boot_ticket=POLICY_MAX_TICKET)
    emu.policy_writes.clear()
    if emu.call(EVT_ISSUE_TICKET, 2) != 1:
        failures.append("ticket: saturated page must still claim")
    elif decode_policy(emu.policy_writes[0][1])["boot_ticket"] != POLICY_MAX_TICKET:
        failures.append(f"ticket: cap broken -> {decode_policy(emu.policy_writes[0][1])}")

    # 15c. corrupt / missing / wrong-magic / wrong-version pages must not write
    bad_pages = {
        "bad crc": encode_policy(flags=0x301, boot_ticket=1)[:0x1C]
                   + bytes([0xAA, 0xBB, 0xCC, 0xDD]),
        "bad magic": b"XXXX" + encode_policy(flags=0x301, boot_ticket=1)[4:],
        "bad version": encode_policy(flags=0x301, boot_ticket=1)[:4]
                       + (2).to_bytes(4, "little")
                       + encode_policy(flags=0x301, boot_ticket=1)[8:],
        "empty": b"",
    }
    for label, blob in bad_pages.items():
        emu.policy_writes.clear(); emu.policy_page = blob
        rc = emu.call(EVT_ISSUE_TICKET, 2)
        if rc != 0 or emu.policy_writes:
            failures.append(f"ticket: {label} must decline without writing "
                            f"(rc={rc}, writes={emu.policy_writes})")

    # 15d. a short read declines too (page unreadable)
    emu.policy_page = encode_policy(flags=0x301, boot_ticket=1)
    emu.policy_writes.clear(); emu.expdb_read_ret = 16
    if emu.call(EVT_ISSUE_TICKET, 2) != 0 or emu.policy_writes:
        failures.append("ticket: short read must decline without writing")
    emu.expdb_read_ret = None

    # 16. theme palette: ui_state.policy_flags bit10 (FLAG_UI_CLASSIC) switches
    #     every colour the module paints (pal_ambient is the default and must stay
    #     byte-identical, which the earlier cases already pin).
    C_BG_A, C_BAND_A, C_ACC_A = PAL_AMBIENT[0], PAL_AMBIENT[1], PAL_AMBIENT[2]
    C_BG_C, C_BAND_C, C_ACC_C = PAL_CLASSIC[0], PAL_CLASSIC[1], PAL_CLASSIC[2]
    if not (C_BG_A != C_BG_C and C_BAND_A != C_BAND_C and C_ACC_A != C_ACC_C):
        failures.append("theme: classic palette must differ from ambient")

    # 16a. classic: logo draw paints classic bg / band / accent, and the
    #      selected row box uses the inverse (white box, black text)
    emu.set_ui(sel=0, drawn=0, flags=FLAG_UI_CLASSIC)
    emu.disp_calls = 0
    if emu.call(2, 0) != 1:
        failures.append("theme: classic logo must still claim")
    if emu.px(0, 0) != C_BAND_C:
        failures.append(f"theme: classic band pixel {emu.px(0, 0):#x} != "
                        f"{C_BAND_C:#x}")
    if emu.px(WIDTH - 1, HEIGHT >> 3) != C_ACC_C:
        failures.append(f"theme: classic accent pixel "
                        f"{emu.px(WIDTH - 1, HEIGHT >> 3):#x} != {C_ACC_C:#x}")
    if emu.count(PAL_CLASSIC[4]) == 0:                 # selected-row box
        failures.append("theme: classic selected-row box colour not painted")
    if emu.count(PAL_CLASSIC[5]) == 0:                 # inverse label text
        failures.append("theme: classic inverse label text not painted")
    if emu.count(C_BG_A) != 0 or emu.count(C_BAND_A) != 0:
        failures.append("theme: classic draw leaked ambient colours")

    # 16b. ambient (flags without bit10) paints the ambient palette, and other
    #      flag bits must not switch the theme
    emu.set_ui(sel=0, drawn=0, flags=0x301)
    if emu.call(2, 0) != 1:
        failures.append("theme: ambient logo must claim")
    if emu.px(0, 0) != C_BAND_A:
        failures.append(f"theme: ambient band pixel {emu.px(0, 0):#x} != "
                        f"{C_BAND_A:#x}")
    if emu.count(C_BAND_C) != 0:
        failures.append("theme: ambient draw leaked classic colours")

    # 16c. the early badge (EVT 1) follows the same palette
    emu.set_ui(sel=0, drawn=0, flags=FLAG_UI_CLASSIC)
    if emu.call(1, 0) != 0:
        failures.append("theme: classic early badge must return 0")
    margin = WIDTH >> 4
    y0 = HEIGHT - (HEIGHT >> 3)
    if emu.px(margin + 4, y0 + 40) != C_BAND_C:
        failures.append(f"theme: classic badge body {emu.px(margin + 4, y0 + 40):#x}"
                        f" != {C_BAND_C:#x}")
    emu.set_ui(sel=0, drawn=0, flags=0)

    if failures:
        for f in failures:
            print(f"[FAIL] {f}")
        print("RESULT: FAIL (fbui_xaga)")
        return 1
    print(
        f"[PASS] fbui_xaga module {n} B: logo claim -> draw, sel repaint,"
        f" 3/5-row layouts, invalid selection, poll tick, decline paths"
    )
    print(
        "[PASS] fbui_xaga RAM fastboot boot: EVT5 staging, zero-padded AVB "
        "buffer, AvbOps->get_preloaded_partition"
    )
    print(
        "[PASS] fbui_xaga remote diag: EVT7 PING/STATUS/UI_STATE, bounded "
        "expdb paging with ASCII sanitise"
    )
    print(
        "[PASS] fbui_xaga boot ticket: EVT6 fail-closed POLICY ticket "
        "increment + saturation"
    )
    print(
        "[PASS] fbui_xaga themes: FLAG_UI_CLASSIC switches palette (menu + badge)"
    )
    print("RESULT: PASS (fbui_xaga 5 suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

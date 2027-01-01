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
    API_DISP_UPD,
    API_GD_PTR,
    API_UI_STATE,
    C_ACCENT,
    C_BAND,
    C_BG,
    C_BOX,
    C_SEL_BOX,
    C_SEL_TEXT,
    C_TEXT,
    C_TITLE,
    MENU_LABEL_OFF,
    MENU_TABLE_COUNT,
    MENU_TABLE_BIN,
    MENU_TABLE_STRIDE,
    MENU_TABLE_VA,
    MENU_VALID_OFF,
    UI_DRAWN_OFF,
    UI_SEL_OFF,
    build_fbui_xaga_module,
)
import core.mirror_xaga as MX  # noqa: E402

# The module reads the stock item table through an absolute VA; a wrong constant
# is an unmapped read (data abort) on device, so pin it against the mirror ALIAS.
assert MENU_TABLE_VA == MX.ALIAS + MENU_TABLE_BIN, (
    f"MENU_TABLE_VA {MENU_TABLE_VA:#x} != ALIAS + {MENU_TABLE_BIN:#x}"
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

WIDTH = 1080
HEIGHT = 2460


class Emu:
    def __init__(self) -> None:
        self.module = build_fbui_xaga_module("lk_a")
        self.disp_calls = 0
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc = self.uc
        uc.mem_map(MODULE_BASE, 0x10000)
        uc.mem_write(MODULE_BASE, self.module)
        uc.mem_map(FB_BASE, (WIDTH * HEIGHT * 4 + 0xFFF) & ~0xFFF)
        uc.mem_map(API_BASE, 0x10000)
        uc.mem_map(STACK - STACK_SIZE, STACK_SIZE)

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
        # disp_update stub: infinite loop (we stop on the hook)
        uc.mem_write(DISP_STUB, struct.pack("<I", 0x14000000))

        def on_code(u, address, size, _ud):
            if address == DISP_STUB:
                self.disp_calls += 1
                u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

        uc.hook_add(UC_HOOK_CODE, on_code, begin=DISP_STUB, end=DISP_STUB + 3)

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

    def set_ui(self, sel: int, drawn: int) -> None:
        ui = bytearray(0x48)
        struct.pack_into("<I", ui, UI_SEL_OFF, sel)
        struct.pack_into("<I", ui, UI_DRAWN_OFF, drawn)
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
    if emu.disp_calls != 2:
        failures.append(f"menu index change disp_update count {emu.disp_calls} != 2")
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
    calls = emu.disp_calls
    if emu.call(3, 2) != 1:
        failures.append("sel=2 must return 1")
    after = bytes(emu.uc.mem_read(FB_BASE, WIDTH * HEIGHT * 4))
    if emu.disp_calls != calls + 1:
        failures.append("sel change must trigger exactly one disp_update")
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
    if diff_bytes > 2 * box_h + 4:
        failures.append(f"sel change touched {diff_bytes} rows, expected <= 2 boxes")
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

    # 12. other events decline
    if emu.call(5, 0) != 0 or emu.call(6, 0) != 0:
        failures.append("unrelated events must decline")

    if failures:
        for f in failures:
            print(f"[FAIL] {f}")
        print("RESULT: FAIL (fbui_xaga)")
        return 1
    print(
        f"[PASS] fbui_xaga module {n} B: logo claim -> draw, sel repaint,"
        f" 3/5-row layouts, invalid selection, poll tick, decline paths"
    )
    print("RESULT: PASS (fbui_xaga 1 suite / 13 cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

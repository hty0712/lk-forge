#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/fbui_xaga.py -- xaga boot-menu fbui slot module (ARM64 PIC, L1 API only).

Renders a graphic boot menu into the xaga framebuffer while the *stock*
``boot_menu_select`` (bin@0xB300) keeps owning the state machine:

  EVT_FASTBOOT_LOGO (2, arg 0)      draw the whole menu, return 1 -> the stock
                                    text menu (``update_menu``) is skipped.
  EVT_FASTBOOT_TICK (3, arg 0..4)   stock selection index changed (every
                                    ``update_menu(sel)`` call site is re-pointed
                                    at the slot, including the wrap-around one)
                                    -> repaint, return 1.
  EVT_FASTBOOT_TICK (3, arg>=0x100) key poll tick (arg & 0xFF = key index, emitted
                                    by the ``detect_key`` call-site hook, which
                                    always replays the stock key read itself) ->
                                    return 1 so the screen stays claimed.
  EVT_EARLY_INIT (1) / anything else: return 0 (stock logo / no opinion).

The module never drives boot itself: the stock loop still advances the selection
on the select key and boots the chosen entry on the OK key, so this renderer is
purely presentational and cannot change which mode boots.

Row list, labels and the highlighted index are read at runtime from the stock
``boot_menu_select`` item table in the lk payload (``MENU_TABLE_VA``; 5 entries of
32 B: +0x00 mode id, +0x08 label cstr, +0x10 callback, +0x18 valid byte).  xaga
enables the two extra ``Normal Boot +ftrace/+initcall`` rows at runtime, so a
hard-coded 3-row list would desync from the mode the OK key boots.

Requires the xaga mirror hooks (core/mirror_xaga.py ``build_menu_hooks``), which
pass arg = 0x100 | key-index from the poll site and arg = menu index from the
``update_menu`` sites.
"""
from __future__ import annotations

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

from core.font8x16 import FONT_8X16, FONT_FIRST, FONT_H, FONT_LAST, FONT_W

_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

# L1 API table offsets (same ABI as core/fbui_pro_parts/symbols.py)
API_INFO = 0x08
API_GD_PTR = 0x28
API_DISP_UPD = 0x38
API_CUR_TIME = 0x90
API_UI_STATE = 0x98
API_MEMALIGN = 0xC0
API_BIO_OPEN = 0x10
API_BIO_READ = 0x18
API_BIO_CLOSE = 0x20
API_BIO_WRITE = 0x88

# UI_STATE field offsets used by this module (see core/mirror_xaga.py UI_STATE)
UI_SEL_OFF = 0x04
UI_DRAWN_OFF = 0x1C

# GraphicsDevice layout (mtk_cfb.c:84)
GD_FRAME_ADDR = 0x00
GD_WIDTH = 0x14
GD_HEIGHT = 0x18
BPP_BYTES = 4

# Stock boot_menu_select item table: bin@0xB79F8 -> VA = ALIAS + 0xB79F8.
# 5 entries x 32 B: +0x00 mode id, +0x08 label, +0x10 callback, +0x18 valid byte.
# (ALIAS = 0xFFFF000050F00000; verify/emu_fbui_xaga.py re-derives this from
# core.mirror_xaga.ALIAS so a typo here cannot silently ship into a module.)
MENU_TABLE_BIN = 0x0B79F8
MENU_TABLE_VA = 0xFFFF000050F00000 + MENU_TABLE_BIN
MENU_TABLE_STRIDE = 0x20
MENU_TABLE_COUNT = 5
MENU_VALID_OFF = 0x18
MENU_LABEL_OFF = 0x08

# ---- RAM fastboot boot (EVT_FASTBOOT_BOOT) -------------------------------------
# The slot loader hands this module a 2 MiB-aligned arena: [arena, arena+0x200000)
# is flipped to RO+X and executed, the 64 KiB right after it stays RW.  The
# module parks its RAM-boot state there (`scratch(reg)` in _emit_fbboot),
# addressed through the arena alignment instead of a stored pointer.
EVT_FASTBOOT_BOOT = 5
EVT_ISSUE_TICKET = 6
EVT_REMOTE_CMD = 7
POLICY_MAX_TICKET = 16               # same cap as the cross-arch slot_c module

# ---- L1 remote diagnostics (EVT_REMOTE_CMD) --------------------------------
REMOTE_CMD_PING = 1
REMOTE_CMD_STATUS = 3
REMOTE_CMD_UI_STATE = 4
REMOTE_CMD_EXPDB_BASE = 0x100
# Measured on device: the active ring is the trailing 2 MiB of the 128 MiB
# `expdb` partition -- `log_emmc_header` (sig 0x785690EF) sits in its last 4 KiB
# at 0x7FFF000, and every log write lands inside [0x7E00000, 0x8000000).  Same
# geometry as the Z8/Y7s modules (window = partition_size - 2 MiB), so the host
# `expdb:<page>` contract is identical across devices.
EXPDB_RING_OFF = 0x7E00000
EXPDB_RING_SIZE = 0x200000
EXPDB_PAGE_SIZE = 64
EXPDB_MAX_PAGES = EXPDB_RING_SIZE // EXPDB_PAGE_SIZE
ARENA_RO_SIZE = 0x200000
STAGE_SCRATCH_OFF = 0x200000
# Breadcrumb record on the work slot: {u32 magic, u32 id, u64 value}, one per
# staging milestone (see _emit_fbboot).  A crash later in the boot flow then
# leaves the last reached stage on flash.
BREADCRUMB_OFF = 0x780000
BREADCRUMB_MAGIC = 0x31424758          # "XGB1" little-endian
MARK_ENTER = 1
MARK_STAGE_SIZE = 2
MARK_ALLOC = 3
MARK_COPIED = 4
MARK_INSTALLED = 5
MARK_PRELOAD = 6
MARK_BAD_ARG = 0x11
MARK_BAD_MAGIC = 0x12
MARK_BAD_ALLOC = 0x13
# boot_a / boot_b partition size on xaga (blockdev on device) -- the staged
# buffer must cover the whole partition because libavb's load_full_partition()
# compares out_num_bytes_preloaded against the partition size, and that is the
# size this module reports.
BOOT_PART_SIZE = 0x4000000
# LK publishes max-download-size 0x8000000 (128 MiB download buffer); anything
# larger cannot have arrived over `download:` anyway.
FB_STAGE_MAX = 0x8000000
# &AvbOps.get_preloaded_partition (avb_hal.c `AvbOps ops` + 0x20; stock NULL).
AVB_OPS_VA = 0xFFFF000050FC33B0
AVB_PRELOAD_VA = AVB_OPS_VA + 0x20
# "ANDROID!" boot image magic, first four bytes little-endian.
BOOT_MAGIC_WORD = 0x52444E41

# Colours (XRGB8888, same encoding as the on-device pixel probe 0xFF00FF00)
# ---- theme palettes (selected at runtime from POLICY_FLAG_UI_CLASSIC) --------
# Ambient (default): the deep-space blue used since the first xaga menu build.
# Classic: high-contrast mono/terminal look (black bg, white inverse selection).
FLAG_UI_CLASSIC = 1 << 10            # core/policy.py FLAG_UI_CLASSIC (bit10)

PAL_BG, PAL_BAND, PAL_ACCENT, PAL_TITLE = 0, 1, 2, 3
PAL_SEL_BOX, PAL_SEL_TEXT, PAL_BOX, PAL_TEXT, PAL_FOOT = 4, 5, 6, 7, 8
PAL_LEN = 9

C_BG = 0xFF0A0F1C
C_BAND = 0xFF10203A
C_ACCENT = 0xFF2F81F7
C_TITLE = 0xFFF0F6FC
C_SEL_BOX = 0xFF1F6FEB
C_SEL_TEXT = 0xFFFFFFFF
C_BOX = 0xFF121C2E
C_TEXT = 0xFF8BA3C7
C_FOOT = 0xFF6E7F99

PAL_AMBIENT = (C_BG, C_BAND, C_ACCENT, C_TITLE, C_SEL_BOX, C_SEL_TEXT,
               C_BOX, C_TEXT, C_FOOT)
PAL_CLASSIC = (0xFF000000, 0xFF161616, 0xFF00C853, 0xFFFFFFFF,
               0xFFFFFFFF, 0xFF000000, 0xFF1C1C1C, 0xFFD0D0D0, 0xFF9E9E9E)

# The 64 KiB RW scratch (arena + 2 MiB) holds the pointer to the active palette.
# +0x00..+0x28 belong to the RAM fastboot-boot state, so the theme pointer lives
# safely past it.
PAL_SCRATCH_OFF = 0x40
C_BRAND = 0xFF44536B

TITLE = b"LK-FORGE  XAGA"
BRAND1 = b"LK-FORGE"
FOOTER = b"VOL-UP: SELECT   VOL-DN: OK"

# EVT_EARLY_INIT badge geometry (fixed pixel size; anchored to the margin)
BADGE_W = 168
BADGE_H = 64

ITEM_SCALE = 4
TITLE_SCALE = 3
FOOTER_SCALE = 2
BRAND_SCALE = 2

# Highlight capsule slide animation (menu selection change).
# SEL_ANIM_FRAMES frames, one per SEL_ANIM_MS milliseconds -> ~96 ms of travel
# (16 ms = one 60 Hz panel refresh; 15 ms beat against the panel and made the
# frames look smeared).  Only the capsule BOX moves: the labels stay put in
# their own rows, so nothing bright ever travels across the screen -- drawing
# the capsule's white label at intermediate y read as text ghosting on device.
# Each frame issues exactly one disp_update (measured 2.2 ms on the xaga panel).
SEL_ANIM_FRAMES = 6
SEL_ANIM_MS = 16
SEL_ANIM_SPINS = 200000


def _mov32(reg: str, value: int) -> str:
    """Emit a movz/movk pair sequence materialising a 32-bit constant."""
    v = value & 0xFFFFFFFF
    out = [f"    movz {reg}, #{v & 0xFFFF}"]
    hi = (v >> 16) & 0xFFFF
    if hi:
        out.append(f"    movk {reg}, #{hi}, lsl #16")
    return "\n".join(out)


def _mov64(reg: str, value: int) -> str:
    """Emit a movz/movk sequence materialising a 64-bit constant."""
    v = value & 0xFFFFFFFFFFFFFFFF
    out = [f"    movz {reg}, #{v & 0xFFFF}"]
    for shift in (16, 32, 48):
        part = (v >> shift) & 0xFFFF
        if part:
            out.append(f"    movk {reg}, #{part}, lsl #{shift}")
    return "\n".join(out)


def _entry_addr(reg: str, index_reg: str) -> str:
    """Emit: reg = MENU_TABLE_VA + index_reg * MENU_TABLE_STRIDE."""
    shift = {0x20: 5, 0x10: 4, 0x40: 6}[MENU_TABLE_STRIDE]
    return (
        _mov64(reg, MENU_TABLE_VA)
        + f"\n    lsl w13, {index_reg}, #{shift}\n"
        + f"    add {reg}, {reg}, w13, uxtw\n"
    )


def _scratch(reg: str = "x9") -> str:
    """reg = (adr(xg_preload) & ~0x1FFFFF) + STAGE_SCRATCH_OFF (the RW scratch)."""
    return (
        f"    adr  {reg}, xg_preload\n"
        f"    lsr  {reg}, {reg}, #21\n"
        f"    lsl  {reg}, {reg}, #21\n"
        f"    add  {reg}, {reg}, #{STAGE_SCRATCH_OFF}\n"
    )


def _color(reg: str, idx: int) -> str:
    """Load a colour from the active palette (pointer parked in the RW scratch).

    Emitted as `scratch -> palette pointer -> colour word`; every colour site can
    use it because fill_rect/draw_text clobber x0..x17, so no register can carry
    the pointer across a call.
    """
    return (
        _scratch("x9")
        + f"    ldr  x9, [x9, #{PAL_SCRATCH_OFF}]\n"
        + f"    ldr  {reg}, [x9, #{idx * 4}]"
    )


def _text_px(text: bytes, scale: int) -> int:
    return len(text) * FONT_W * scale


def _db_blob(label: str, raw: bytes) -> str:
    lines = [f"{label}:"]
    for i in range(0, len(raw), 16):
        chunk = raw[i:i + 16]
        lines.append("    .byte " + ", ".join(f"0x{b:02X}" for b in chunk))
    return "\n".join(lines)


def _emit_helpers() -> str:
    """fill_rect / draw_text primitives (x19..x28 preserved, x0..x17 scratch)."""
    return """
// ---------------------------------------------------------------------------
// fill_rect(w0=x, w1=y, w2=w, w3=h, w4=colour)
//   clobbers x0..x11.  x23=fb, w24=width, w25=height, w26=stride preserved.
// ---------------------------------------------------------------------------
fill_rect:
    cmp w2, #0
    b.le fr_ret
    cmp w3, #0
    b.le fr_ret
    cmp w0, #0
    b.lt fr_ret
    cmp w1, #0
    b.lt fr_ret
    add w6, w0, w2
    cmp w6, w24
    b.ls fr_xok
    mov w6, w24
    cmp w6, w0
    b.le fr_ret
fr_xok:
    add w8, w1, w3
    cmp w8, w25
    b.ls fr_yok
    mov w8, w25
    cmp w8, w1
    b.le fr_ret
fr_yok:
    mul w7, w1, w26
    add x9, x23, w7, uxtw
fr_row:
    add x10, x9, w0, uxtw #2
    mov w11, w0
fr_col:
    cmp w11, w6
    b.hs fr_row_end
    str w4, [x10], #4
    add w11, w11, #1
    b fr_col
fr_row_end:
    add w1, w1, #1
    cmp w1, w8
    b.hs fr_ret
    add x9, x9, w26, uxtw
    b fr_row
fr_ret:
    ret

// ---------------------------------------------------------------------------
// text_px(x0=cstr, w1=scale) -> w0 = pixel width (bounded 64 chars)
//   clobbers x0,x8,x9,x10.
// ---------------------------------------------------------------------------
text_px:
    mov x8, x0
    mov w9, #0
tp_loop:
    cmp w9, #64
    b.hs tp_done
    ldrb w10, [x8, w9, uxtw]
    cbz w10, tp_done
    add w9, w9, #1
    b tp_loop
tp_done:
    lsl w10, w1, #3
    mul w0, w9, w10
    ret

// ---------------------------------------------------------------------------
// draw_text(w0=x, w1=y, x2=cstr, w3=scale(1..4), w4=colour) -> w0 = end x
//   clobbers x0..x17.
// ---------------------------------------------------------------------------
draw_text:
    mov x8, x2
    mov w9, w0
    mov w10, w1
dt_char:
    ldrb w11, [x8], #1
    cbz w11, dt_done
    sub w13, w11, #{FONT_FIRST}
    cmp w13, #{FONT_SPAN}
    b.hs dt_adv
    lsl w13, w13, #4
    adr x12, font_tbl
    add x12, x12, w13, uxtw
    mov w15, #0
dt_row:
    ldrb w16, [x12], #1
    mov w17, #0
dt_col:
    tst w16, #0x80
    b.eq dt_col_next
    mul w5, w15, w3
    add w5, w5, w10
    cmp w5, w25
    b.hs dt_col_next
    mul w6, w17, w3
    add w6, w6, w9
    cmp w6, w24
    b.hs dt_col_next
    mov w7, #0
dt_brow:
    cmp w7, w3
    b.hs dt_col_next
    add w0, w5, w7
    cmp w0, w25
    b.hs dt_col_next
    mul w1, w0, w26
    add x1, x23, w1, uxtw
    add x1, x1, w6, uxtw #2
    mov w2, #0
dt_bcol:
    cmp w2, w3
    b.hs dt_brow_next
    add w13, w6, w2
    cmp w13, w24
    b.hs dt_brow_next
    str w4, [x1], #4
    add w2, w2, #1
    b dt_bcol
dt_brow_next:
    add w7, w7, #1
    b dt_brow
dt_col_next:
    lsl w16, w16, #1
    add w17, w17, #1
    cmp w17, #{FONT_W}
    b.lo dt_col
    add w15, w15, #1
    cmp w15, #{FONT_H}
    b.lo dt_row
dt_adv:
    mov w0, w3
    lsl w0, w0, #3
    add w9, w9, w0
    b dt_char
dt_done:
    mov w0, w9
    ret
""".replace("{FONT_FIRST}", str(FONT_FIRST)) \
   .replace("{FONT_SPAN}", str(FONT_LAST - FONT_FIRST + 1)) \
   .replace("{FONT_W}", str(FONT_W)) \
   .replace("{FONT_H}", str(FONT_H)) + _emit_row_helpers()


def _emit_row_helpers() -> str:
    """layout / draw_row / repaint_sel (row-granular repaint, no full wipe)."""
    return f"""
// ---------------------------------------------------------------------------
// layout() -> w10 = y0 of the first valid row, w13 = row step (h/8),
//             w14 = box height (h/16).  Valid rows are centred vertically.
//   clobbers x0,x12,w10..w17.
// ---------------------------------------------------------------------------
layout:
    mov w10, #0
    mov w11, #0
ly_cnt:
    cmp w11, #{MENU_TABLE_COUNT}
    b.hs ly_done
{_entry_addr("x12", "w11")}
    ldrb w13, [x12, #{MENU_VALID_OFF}]
    cbz w13, ly_next
    add w10, w10, #1
ly_next:
    add w11, w11, #1
    b ly_cnt
ly_done:
    lsr w13, w25, #3                    // row step = h/8
    lsr w14, w25, #4                    // box height = h/16
    lsr w0, w25, #1
    cbz w10, ly_zero
    sub w15, w10, #1
    mul w15, w15, w13
    add w15, w15, w14                   // block height
    lsr w15, w15, #1
    sub w10, w0, w15                    // y0 = h/2 - block/2
    ret
ly_zero:
    mov w10, #0
    ret

// ---------------------------------------------------------------------------
// draw_row(w0 = stock item index, w1 = mode)
//   mode 0 = static row (box PAL_BOX + label PAL_TEXT)
//   mode 1 = selected row (box PAL_SEL_BOX + label PAL_SEL_TEXT)
//   mode 2 = label only (PAL_TEXT), used to keep text on top of the sliding
//            capsule so the letters themselves never move.
//   Invalid entries are skipped.  clobbers x0..x17.
// ---------------------------------------------------------------------------
draw_row:
    stp x29, x30, [sp, #-0x40]!
    str x19, [sp, #0x10]
    str x20, [sp, #0x18]
    str x21, [sp, #0x20]
    str x22, [sp, #0x28]
    str x23, [sp, #0x30]
    mov w20, w0                         // stock index
    mov w21, w1                         // highlight
{_entry_addr("x12", "w20")}
    ldrb w0, [x12, #{MENU_VALID_OFF}]
    cbz w0, dr_ret
    // row ordinal = number of valid entries below this index
    mov w22, #0
    mov w1, #0
dr_ord:
    cmp w1, w20
    b.hs dr_ord_done
{_entry_addr("x12", "w1")}
    ldrb w13, [x12, #{MENU_VALID_OFF}]
    cbz w13, dr_ord_next
    add w22, w22, #1
dr_ord_next:
    add w1, w1, #1
    b dr_ord
dr_ord_done:
    bl layout                           // w10=y0 w13=step w14=box_h
    mul w0, w22, w13
    add w0, w10, w0                     // row y
    str w0, [sp, #0x38]
    // mode 2 = label only (used to repaint text on top of the sliding capsule)
    cmp w21, #2
    b.eq dr_label
    // ---- box ----
    lsr w0, w24, #4                     // x = margin
    ldr w1, [sp, #0x38]                 // y
    lsr w2, w24, #4
    sub w2, w24, w2, lsl #1             // box width
    mov w3, w14                         // box height
    cbz w21, dr_bg_off
{_color("w4", PAL_SEL_BOX)}
    b dr_bg_go
dr_bg_off:
{_color("w4", PAL_BOX)}
dr_bg_go:
    bl fill_rect
    // ---- label ----
dr_label:
{_entry_addr("x12", "w20")}
    ldr x0, [x12, #{MENU_LABEL_OFF}]
    cbz x0, dr_ret
    mov w1, #{ITEM_SCALE}
    bl text_px
    lsr w1, w24, #4                     // margin
    sub w2, w24, w1, lsl #1             // box width
    sub w0, w2, w0
    lsr w0, w0, #1
    add w0, w0, w1                      // x = margin + (box - tw)/2
    ldr w1, [sp, #0x38]
    lsr w13, w25, #5
    sub w13, w13, #{_HALF()}
    add w1, w1, w13                     // y = row_y + h/32 - glyph/2
{_entry_addr("x12", "w20")}
    ldr x2, [x12, #{MENU_LABEL_OFF}]
    mov w3, #{ITEM_SCALE}
    cmp w21, #1
    b.ne dr_tx_off
{_color("w4", PAL_SEL_TEXT)}
    b dr_tx_go
dr_tx_off:
{_color("w4", PAL_TEXT)}
dr_tx_go:
    bl draw_text
dr_ret:
    ldr x23, [sp, #0x30]
    ldr x22, [sp, #0x28]
    ldr x21, [sp, #0x20]
    ldr x20, [sp, #0x18]
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x40
    ret

// ---------------------------------------------------------------------------
// repaint_sel(w0 = old index, w1 = new index)
//   repaints ONLY the two affected rows and refreshes the display, so a
//   selection change never wipes/repaints the whole frame (no screen flash).
//   clobbers x0..x17.
// ---------------------------------------------------------------------------
repaint_sel:
    stp x29, x30, [sp, #-0x30]!
    str x20, [sp, #0x10]
    str x21, [sp, #0x18]
    mov w20, w0
    mov w21, w1
    mov w0, w21
    mov w1, #1
    bl draw_row
    mov w0, w20
    mov w1, #0
    bl draw_row
    mov w0, #0
    mov w1, #0
    mov w2, w24
    mov w3, w25
    ldr x9, [x19, #{API_DISP_UPD}]
    cbz x9, rs_ret
    blr x9
rs_ret:
    ldr x21, [sp, #0x18]
    ldr x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

// ---------------------------------------------------------------------------
// row_y(w0 = stock item index)
//   returns w0 = box y of that entry and w1 = 1, or w1 = 0 when the entry is
//   not selectable.  Same geometry as draw_row/draw_ui (layout()).
//   Keeps x19..x28 untouched (they carry width/height/stride/fb/api across the
//   whole module) and clobbers only x0..x15.
// ---------------------------------------------------------------------------
row_y:
    stp x29, x30, [sp, #-0x20]!
    mov w9, w0                          // stock index
{_entry_addr("x12", "w9")}
    ldrb w0, [x12, #{MENU_VALID_OFF}]
    cbz w0, ry_invalid
    mov w8, #0                          // ordinal
    mov w1, #0
ry_ord:
    cmp w1, w9
    b.hs ry_ord_done
{_entry_addr("x12", "w1")}
    ldrb w13, [x12, #{MENU_VALID_OFF}]
    cbz w13, ry_ord_next
    add w8, w8, #1
ry_ord_next:
    add w1, w1, #1
    b ry_ord
ry_ord_done:
    bl layout                           // w10=y0 w13=step w14=box_h
    mul w0, w8, w13
    add w0, w10, w0
    mov w1, #1
    b ry_ret
ry_invalid:
    mov w0, #0
    mov w1, #0
ry_ret:
    ldp x29, x30, [sp], #0x20
    ret

// ---------------------------------------------------------------------------
// draw_capsule(w0 = capsule y, x1 = label string or NULL)
//   draws ONLY the highlight capsule (selected box + inverse label) at an
//   arbitrary y, so a selection change can slide the capsule between rows
//   without touching the rest of the frame.  Geometry identical to draw_row.
//   clobbers only x0..x15.
// ---------------------------------------------------------------------------
draw_capsule:
    stp x29, x30, [sp, #-0x30]!
    str w0, [sp, #0x10]                 // capsule y
    str x1, [sp, #0x18]                 // label
    lsr w0, w24, #4                     // x = margin
    ldr w1, [sp, #0x10]                 // y
    lsr w2, w24, #4
    sub w2, w24, w2, lsl #1             // box width
    lsr w3, w25, #4                     // box height
{_color("w4", PAL_SEL_BOX)}
    bl fill_rect
    ldr x0, [sp, #0x18]
    cbz x0, dc_ret
    mov w1, #{ITEM_SCALE}
    bl text_px
    lsr w1, w24, #4
    sub w2, w24, w1, lsl #1
    sub w0, w2, w0
    lsr w0, w0, #1
    add w0, w0, w1                      // x = margin + (box - tw)/2
    ldr w1, [sp, #0x10]
    lsr w13, w25, #5
    sub w13, w13, #{_HALF()}
    add w1, w1, w13                     // y = capsule_y + h/32 - glyph/2
    ldr x2, [sp, #0x18]
    mov w3, #{ITEM_SCALE}
{_color("w4", PAL_SEL_TEXT)}
    bl draw_text
dc_ret:
    ldp x29, x30, [sp], #0x30
    ret

// ---------------------------------------------------------------------------
// animate_sel(w0 = old index, w1 = new index)
//   slides the highlight capsule from the old row to the new row in
//   SEL_ANIM_FRAMES frames paced by api->current_time() (SEL_ANIM_MS apart).
//   Every frame repaints the two affected rows as static content, draws the
//   capsule at the interpolated y and refreshes the display once.  Falls back
//   to repaint_sel() when either index is invalid, the new entry has no label
//   or the api exposes no clock.  All animation state lives on the stack so
//   x19..x28 stay intact for the drawing helpers.
// ---------------------------------------------------------------------------
animate_sel:
    stp x29, x30, [sp, #-0x70]!
    str w0, [sp, #0x10]                 // old index
    str w1, [sp, #0x18]                 // new index
    ldr x9, [x19, #{API_CUR_TIME}]
    cbz x9, as_fallback
    blr x9
    str w0, [sp, #0x38]                 // t0 (ms)
    ldr w1, [sp, #0x18]
{_entry_addr("x12", "w1")}
    ldr x9, [x12, #{MENU_LABEL_OFF}]
    cbz x9, as_fallback
    str x9, [sp, #0x30]                 // capsule label
    ldr w0, [sp, #0x10]
    bl row_y
    cbz w1, as_fallback
    str w0, [sp, #0x20]                 // y_old
    ldr w0, [sp, #0x18]
    bl row_y
    cbz w1, as_fallback
    str w0, [sp, #0x28]                 // y_new
    // row range swept by the capsule: [lo..hi] stock indices, inclusive
    ldr w10, [sp, #0x10]
    ldr w11, [sp, #0x18]
    cmp w10, w11
    b.ls as_range_ok
    mov w12, w10
    mov w10, w11
    mov w11, w12
as_range_ok:
    str w10, [sp, #0x58]                // lo
    str w11, [sp, #0x60]                // hi
    ldr w10, [sp, #0x20]
    str w10, [sp, #0x50]                // prev capsule y = y_old
    mov w10, #1
    str w10, [sp, #0x40]                // frame 1..SEL_ANIM_FRAMES
as_loop:
    str wzr, [sp, #0x48]                // bounded spin counter
as_wait:
    ldr x9, [x19, #{API_CUR_TIME}]
    blr x9
    ldr w1, [sp, #0x38]
    ldr w2, [sp, #0x40]
    mov w3, #{SEL_ANIM_MS}
    mul w2, w2, w3
    add w1, w1, w2
    subs w1, w1, w0
    b.le as_draw
    ldr w2, [sp, #0x48]
    add w2, w2, #1
    str w2, [sp, #0x48]
{_mov32("w3", SEL_ANIM_SPINS)}
    cmp w2, w3
    b.lo as_wait
as_draw:
    // ---- erase the previous capsule position back to the background ----
    lsr w0, w24, #4
    ldr w1, [sp, #0x50]
    lsr w2, w24, #4
    sub w2, w24, w2, lsl #1
    lsr w3, w25, #4
{_color("w4", PAL_BG)}
    bl fill_rect
    // ---- repaint every row the capsule has crossed as static content ----
    ldr w10, [sp, #0x58]
    str w10, [sp, #0x68]
as_rows:
    ldr w0, [sp, #0x68]
    mov w1, #0
    bl draw_row
    ldr w10, [sp, #0x68]
    add w10, w10, #1
    str w10, [sp, #0x68]
    ldr w11, [sp, #0x60]
    cmp w10, w11
    b.ls as_rows
    // ---- capsule BOX only (the label never travels) at the interpolated y ----
    ldr w1, [sp, #0x28]
    ldr w2, [sp, #0x20]
    sub w1, w1, w2
    ldr w10, [sp, #0x40]
    mul w1, w1, w10
    mov w3, #{SEL_ANIM_FRAMES}
    sdiv w1, w1, w3
    add w0, w2, w1                      // interpolated capsule y
    str w0, [sp, #0x50]                 // remember for the next erase
    mov x1, #0                          // no label: text stays in its own row
    bl draw_capsule
    // ---- labels back on top so the capsule passes BEHIND the text ----
    ldr w10, [sp, #0x58]
    str w10, [sp, #0x68]
as_lbl:
    ldr w0, [sp, #0x68]
    mov w1, #2
    bl draw_row
    ldr w10, [sp, #0x68]
    add w10, w10, #1
    str w10, [sp, #0x68]
    ldr w11, [sp, #0x60]
    cmp w10, w11
    b.ls as_lbl
    mov w0, #0
    mov w1, #0
    mov w2, w24
    mov w3, w25
    ldr x9, [x19, #{API_DISP_UPD}]
    cbz x9, as_next
    blr x9
as_next:
    ldr w10, [sp, #0x40]
    add w10, w10, #1
    str w10, [sp, #0x40]
    mov w11, #{SEL_ANIM_FRAMES}
    cmp w10, w11
    b.le as_loop
    // ---- settle on the exact highlighted row ----
    ldr w0, [sp, #0x18]
    mov w1, #1
    bl draw_row
    mov w0, #0
    mov w1, #0
    mov w2, w24
    mov w3, w25
    ldr x9, [x19, #{API_DISP_UPD}]
    cbz x9, as_done
    blr x9
    b as_done
as_fallback:
    ldr w0, [sp, #0x10]
    ldr w1, [sp, #0x18]
    bl repaint_sel
as_done:
    ldp x29, x30, [sp], #0x70
    ret
"""


def _HALF() -> int:
    """Half a label glyph height at the item scale."""
    return FONT_H * ITEM_SCALE // 2


def _emit_early_badge() -> str:
    """xg_early: EVT_EARLY_INIT brand badge (bottom-left overlay, never clears)."""
    return f"""
// ---------------------------------------------------------------------------
// xg_early: EVT_EARLY_INIT brand badge.
//   Draws a small LK-FORGE chip in the bottom-left corner ON TOP of whatever
//   the stock code already painted -- it never clears the screen, so the stock
//   splash survives and only the badge is added.  Returns 0.
//   w20 / w21 are free here (event / arg already consumed by the entry).
// ---------------------------------------------------------------------------
xg_early:
    lsr w20, w24, #4                    // x0 = w/16 margin
    lsr w21, w25, #3
    sub w21, w25, w21                   // y0 = h - h/8
    // ---- chip body ----
    mov w0, w20
    mov w1, w21
    mov w2, #{BADGE_W}
    mov w3, #{BADGE_H}
{_color("w4", PAL_BAND)}
    bl fill_rect
    // ---- top accent bar ----
    mov w0, w20
    mov w1, w21
    mov w2, #{BADGE_W}
    mov w3, #4
{_color("w4", PAL_ACCENT)}
    bl fill_rect
    // ---- brand text ----
    add w0, w20, #16
    add w1, w21, #8
    adr x2, s_brand1
    mov w3, #2
{_color("w4", PAL_TITLE)}
    bl draw_text
    // ---- slot line ----
    add w0, w20, #16
    add w1, w21, #42
    adr x2, s_brand2
    mov w3, #1
{_color("w4", PAL_FOOT)}
    bl draw_text
    // ---- display refresh ----
    mov w0, #0
    mov w1, #0
    mov w2, w24
    mov w3, w25
    ldr x9, [x19, #{API_DISP_UPD}]
    cbz x9, xg_ret0
    blr x9
    b xg_ret0
"""


def _emit_fbboot(stage_min: int, stage_max: int, work_slot: str) -> str:
    """xg_fbboot / xg_preload / xg_mark: stage a downloaded boot image in RAM.

    EVT_FASTBOOT_BOOT (x21 = &(dl_base, dl_size)) copies the freshly downloaded
    boot image into a private heap buffer of ``max(stage_min, align(dl_size))``
    bytes, zero-fills the tail and installs ``xg_preload`` as
    ``AvbOps->get_preloaded_partition``.  The stock boot flow then runs
    unchanged: libavb asks for the whole boot partition, gets our buffer
    (``out_num_bytes`` == partition size, which is what
    ``load_full_partition()`` insists on), and verification errors are already
    tolerated in this device's Orange-State boot state, so a custom kernel boots
    with zero flash writes.  Returns 1 when installed, 0 (fail-closed)
    otherwise.

    Every milestone also drops a 16 B breadcrumb at work_slot@BREADCRUMB_OFF
    ({u32 'XGB1', u32 id, u64 value}) through the bio API: a crash inside the
    boot flow leaves the last completed stage on flash, so the device can be
    diagnosed from Android/fastboot without a living expdb ring.
    """

    def scratch(reg: str = "x5") -> str:
        """reg = (adr(xg_preload) & ~0x1FFFFF) + STAGE_SCRATCH_OFF."""
        return (
            f"    adr  {reg}, xg_preload\n"
            f"    lsr  {reg}, {reg}, #21\n"
            f"    lsl  {reg}, {reg}, #21\n"
            f"    add  {reg}, {reg}, #{STAGE_SCRATCH_OFF}\n"
        )

    def mark(mid: int, val_reg: str) -> str:
        # value move first: val_reg may be x0, which the id load would clobber
        return f"    mov  x1, {val_reg}\n    mov  w0, #{mid}\n    bl   xg_mark\n"

    return f"""
// ---------------------------------------------------------------------------
// xg_fbboot: EVT_FASTBOOT_BOOT (5).  x19=api, x21=&(dl_base, dl_size).
// ---------------------------------------------------------------------------
xg_fbboot:
{scratch("x5")}    str  x19, [x5, #0x18]                // api table for xg_mark/xg_preload
                                        // (parked first: even a rejected call marks)
    cbz  x21, xgfb_bad_arg
    ldp  x9, x10, [x21]                  // x9 = dl_base, x10 = dl_size
    cbz  x9, xgfb_bad_arg
    cmp  x10, #0x1000                    // smallest plausible boot.img
    b.lo xgfb_bad_arg
    str  x9,  [x5, #0x20]                // dl_base
    str  x10, [x5, #0x08]                // dl_size
{mark(1, "x10")}{scratch("x5")}    ldr  x9,  [x5, #0x20]
    ldr  x10, [x5, #0x08]
    ldr  w11, [x9]
{_mov32("w12", BOOT_MAGIC_WORD)}         // "ANDR"
    cmp  w11, w12
    b.ne xgfb_bad_magic
    add  x13, x10, #0xFFF
    and  x13, x13, #0xFFFFFFFFFFFFF000   // align_up(dl_size, 4 KiB)
{_mov64("x14", stage_min)}
    cmp  x13, x14
    csel x13, x14, x13, lo               // stage_size = max(stage_min, dl_size)
{_mov64("x15", stage_max)}
    cmp  x13, x15
    b.hi xgfb_bad_alloc
    str  x13, [x5, #0x10]                // stage_size
    ldr  x16, [x19, #{API_MEMALIGN}]
    cbz  x16, xgfb_bad_alloc
{mark(2, "x13")}{scratch("x5")}    ldr  x13, [x5, #0x10]
    ldr  x16, [x19, #{API_MEMALIGN}]
    mov  x0, #0x1000
    mov  x1, x13
    blr  x16
    cbz  x0, xgfb_bad_alloc
{scratch("x5")}    str  x0, [x5, #0x00]                 // stage_va
{mark(3, "x0")}
    // copy dl_base[0..dl_size) -> stage_va (16 B loop + byte tail)
{scratch("x5")}    ldr  x15, [x5, #0x00]                // stage_va
    ldr  x9,  [x5, #0x20]                // dl_base
    ldr  x10, [x5, #0x08]                // dl_size
    ldr  x13, [x5, #0x10]                // stage_size
    mov  x11, x9
    mov  x12, x15
    lsr  x16, x10, #4
    cbz  x16, xgfb_c_tail
xgfb_c16:
    ldp  x5, x6, [x11], #16
    stp  x5, x6, [x12], #16
    subs x16, x16, #1
    b.ne xgfb_c16
xgfb_c_tail:
    and  x16, x10, #15
    cbz  x16, xgfb_zero
xgfb_cbyte:
    ldrb w5, [x11], #1
    strb w5, [x12], #1
    subs x16, x16, #1
    b.ne xgfb_cbyte
xgfb_zero:
    // zero [dl_size, stage_size) so AVB reads past the image see clean zeros
    sub  x16, x13, x10
    cbz  x16, xgfb_mark4
xgfb_z16:
    lsr  x5, x16, #4
    cbz  x5, xgfb_z_tail
xgfb_z16_lp:
    stp  xzr, xzr, [x12], #16
    subs x5, x5, #1
    b.ne xgfb_z16_lp
xgfb_z_tail:
    and  x16, x16, #15
    cbz  x16, xgfb_mark4
xgfb_zbyte:
    strb wzr, [x12], #1
    subs x16, x16, #1
    b.ne xgfb_zbyte
xgfb_mark4:
{mark(4, "x15")}    // install AvbOps->get_preloaded_partition
{_mov64("x6", AVB_PRELOAD_VA)}\n    adr  x7, xg_preload
    str  x7, [x6]                        // AVB asks us for the boot partition
{mark(5, "x7")}    b    xg_ret1

// decline reasons: fastboot INFO line + a breadcrumb id (0x11..0x13)
xgfb_bad_arg:
    mov  w0, #0x11
    mov  x1, xzr
    bl   xg_mark
    adr  x0, s_fb_arg
    b    xgfb_info
xgfb_bad_magic:
    mov  w0, #0x12
    mov  x1, xzr
    bl   xg_mark
    adr  x0, s_fb_magic
    b    xgfb_info
xgfb_bad_alloc:
    mov  w0, #0x13
    mov  x1, xzr
    bl   xg_mark
    adr  x0, s_fb_alloc
xgfb_info:
    ldr  x9, [x19, #{API_INFO}]
    cbz  x9, xg_ret0
    blr  x9
    b    xg_ret0

// ---------------------------------------------------------------------------
// xg_preload(ops, partition, num_bytes, **out_pointer, *out_num_preloaded)
//   AvbOps->get_preloaded_partition.  Returns AVB_IO_RESULT_OK (0) with
//   *out_pointer = NULL for every other partition (libavb falls back to
//   read_from_partition); for boot / boot_a / boot_b it hands back the staged
//   buffer and reports the full requested size, or AVB_IO_RESULT_ERROR_IO (2)
//   when we cannot satisfy the request (never a silent flash fallback).
// ---------------------------------------------------------------------------
xg_preload:
    stp  x29, x30, [sp, #-0x30]!
    stp  x19, x20, [sp, #0x10]
    stp  x21, x22, [sp, #0x20]
    mov  x19, x3                         // &out_pointer
    mov  x20, x4                         // &out_num_preloaded
    mov  x21, x2                         // num_bytes
    str  xzr, [x19]
    str  xzr, [x20]
    cbz  x1, xgpl_ok
    ldr  w8, [x1]                        // "boot"
    movz w9, #0x6F62                     // "bo"
    movk w9, #0x746F, lsl #16            // "ot"
    cmp  w8, w9
    b.ne xgpl_ok
    ldrb w8, [x1, #4]
    cbz  w8, xgpl_match                  // "boot"
    cmp  w8, #0x5F                       // '_' -> boot_a / boot_b
    b.ne xgpl_ok
    ldrb w8, [x1, #6]
    cbnz w8, xgpl_ok
xgpl_match:
{scratch("x9")}    ldr  x10, [x9, #0x00]                // stage_va
    ldr  x11, [x9, #0x10]                // stage_size
    cbz  x10, xgpl_ok
    cmp  x21, x11
    b.hi xgpl_err
    str  x10, [x19]
    str  x21, [x20]
{mark(6, "x21")}xgpl_ok:
    mov  w0, #0                          // AVB_IO_RESULT_OK
    b    xgpl_ret
xgpl_err:
    mov  w0, #2                          // AVB_IO_RESULT_ERROR_IO
xgpl_ret:
    ldp  x21, x22, [sp, #0x20]
    ldp  x19, x20, [sp, #0x10]
    ldp  x29, x30, [sp], #0x30
    ret

// ---------------------------------------------------------------------------
// xg_mark(w0 = id, x1 = value): best-effort breadcrumb at work_slot+SCRATCH.
// Preserves x19..x28 and never fails the caller.
// ---------------------------------------------------------------------------
xg_mark:
    stp  x29, x30, [sp, #-0x50]!
    stp  x19, x20, [sp, #0x10]
    stp  x21, x22, [sp, #0x20]
    mov  w19, w0
    mov  x20, x1
{scratch("x9")}    ldr  x21, [x9, #0x18]                // api table
    cbz  x21, xm_ret
    adr  x0, s_slot_name
    ldr  x9, [x21, #{API_BIO_OPEN}]
    cbz  x9, xm_ret
    blr  x9
    cbz  x0, xm_ret
    mov  x22, x0                         // bdev
{_mov32("w8", BREADCRUMB_MAGIC)}\n    str  w8, [sp, #0x30]
    str  w19, [sp, #0x34]
    str  x20, [sp, #0x38]
    mov  x0, x22
    add  x1, sp, #0x30
{_mov64("x2", BREADCRUMB_OFF)}\n    mov  x3, #16
    ldr  x9, [x21, #{API_BIO_WRITE}]
    cbz  x9, xm_close
    blr  x9
xm_close:
    mov  x0, x22
    ldr  x9, [x21, #{API_BIO_CLOSE}]
    cbz  x9, xm_ret
    blr  x9
xm_ret:
    ldp  x21, x22, [sp, #0x20]
    ldp  x19, x20, [sp, #0x10]
    ldp  x29, x30, [sp], #0x50
    ret

    .balign 4
s_fb_arg:   .asciz "LKF: boot arg"
s_fb_magic: .asciz "LKF: boot magic"
s_fb_alloc: .asciz "LKF: boot stage"
    .balign 4
"""


def _emit_ticket() -> str:
    """EVT_ISSUE_TICKET (6): read-verify-increment-write POLICY.boot_ticket.

    xaga's mirror dispatches this whenever the stock reboot-to-fastboot /
    reboot-to-recovery path sets its restart reason, so a reboot issues the
    one-shot ticket the L0 gate (`build_fbgate`) needs to let the *next* boot
    proceed.  Same fail-closed contract as `slot_c`'s handler:

      * the work slot's POLICY page (32 B @0x7F0000) must be readable, carry
        magic "PLCY" + version 1, and its IEEE CRC32 over bytes[0:0x1C] must
        match -- anything else declines (return 0) and writes nothing;
      * boot_ticket (u32 @+0x10) saturates at POLICY_MAX_TICKET (16);
      * the page is written back with a recomputed CRC32; a short write means
        the ticket never landed -> decline (return 0), never claim success.

    The mirror passes the restart mode in arg (not a partition name), so the
    work slot is the module's own `s_slot_name`.
    """
    return f"""
xg_ticket:
    stp x29, x30, [sp, #-0x50]!
    mov x29, sp
    ldr x9, [x19, #{API_BIO_OPEN}]
    cbz x9, xgt_bad
    adr x0, s_slot_name
    blr x9
    cbz x0, xgt_bad
    mov x20, x0                         // handle
    mov x0, x20
    mov x1, sp
    {_mov32("w2", 0x7F0000)}
    mov w3, #32
    ldr x9, [x19, #{API_BIO_READ}]
    cbz x9, xgt_close_bad
    blr x9
    cmp x0, #32
    b.ne xgt_close_bad
    ldr w8, [sp, #0x00]                 // magic "PLCY"
    movz w9, #0x4C50
    movk w9, #0x5943, lsl #16
    cmp w8, w9
    b.ne xgt_close_bad
    ldr w8, [sp, #0x04]                 // version == 1
    cmp w8, #1
    b.ne xgt_close_bad
    mov x0, sp
    mov w1, #0x1C
    bl xg_crc32
    ldr w9, [sp, #0x1C]
    cmp w0, w9
    b.ne xgt_close_bad
    ldr w10, [sp, #0x10]                // boot_ticket
    cmp w10, #{POLICY_MAX_TICKET}
    b.hs xgt_store
    add w10, w10, #1
xgt_store:
    str w10, [sp, #0x10]
    mov x0, sp
    mov w1, #0x1C
    bl xg_crc32
    str w0, [sp, #0x1C]
    mov x0, x20
    mov x1, sp
    {_mov32("w2", 0x7F0000)}
    mov w3, #32
    ldr x9, [x19, #{API_BIO_WRITE}]
    cbz x9, xgt_close_bad
    blr x9
    mov x22, x0
    mov x0, x20
    ldr x9, [x19, #{API_BIO_CLOSE}]
    cbz x9, xgt_bad
    blr x9
    cmp x22, #32
    b.ne xgt_bad
    mov w0, #1
    ldp x29, x30, [sp], #0x50
    b xg_epi
xgt_close_bad:
    mov x0, x20
    ldr x9, [x19, #{API_BIO_CLOSE}]
    cbz x9, xgt_bad
    blr x9
xgt_bad:
    mov w0, #0
    ldp x29, x30, [sp], #0x50
    b xg_epi

// w0 = IEEE 802.3 CRC32(x0 = buf, w1 = len); clobbers x0..x6
xg_crc32:
    mvn w2, wzr
    movz w5, #0x8320
    movk w5, #0xEDB8, lsl #16
    cbz w1, xgc_done
xgc_byte:
    ldrb w3, [x0], #1
    eor w2, w2, w3
    mov w4, #8
xgc_bit:
    and w6, w2, #1
    lsr w2, w2, #1
    cbz w6, xgc_nobit
    eor w2, w2, w5
xgc_nobit:
    subs w4, w4, #1
    b.ne xgc_bit
    subs w1, w1, #1
    b.ne xgc_byte
xgc_done:
    mvn w0, w2
    ret
"""


def _emit_remote() -> str:
    """EVT_REMOTE_CMD (7): PING / STATUS / UI_STATE / expdb page (L1 host diag).

    Same wire contract as the cross-arch `slot_c` module so host tooling stays
    portable:
      * 1  -> info("REMOTE:PONG_A64")
      * 3  -> info("REMOTE:STATUS_A64")
      * 4  -> info("UI:AMBIENT_OK" | "UI:CLASSIC_OK" | "UI:NONE") from ui_state
      * >= 0x100 -> page index = cmd - 0x100, bounded by EXPDB_MAX_PAGES; read 64
        bytes of the `expdb` ring, map every byte outside 32..126 to '.', emit
        the line through info().
    Anything else declines (return 0).  xaga's `expdb` ring is the trailing
    2 MiB window of a 128 MiB partition (base 0x7E00000, `log_emmc_header` in the
    last 4 KiB at 0x7FFF000, measured on device).
    """
    return f"""
xg_remote:
    cmp w21, #{REMOTE_CMD_PING}
    b.eq xgr_ping
    cmp w21, #{REMOTE_CMD_STATUS}
    b.eq xgr_status
    cmp w21, #{REMOTE_CMD_UI_STATE}
    b.eq xgr_uistate
    cmp w21, #{REMOTE_CMD_EXPDB_BASE}
    b.hs xgr_expdb
    b xg_ret0

xgr_ping:
    adr x0, s_rpong
    b xgr_info1
xgr_status:
    adr x0, s_rstat
xgr_info1:
    ldr x9, [x19, #{API_INFO}]
    cbz x9, xg_ret0
    blr x9
    b xg_ret1
xgr_uistate:
    ldr w8, [x27, #{UI_DRAWN_OFF}]
    and w8, w8, #0xf
    cmp w8, #2
    b.ne xgr_uicls
    adr x0, s_rui_amb
    b xgr_info1
xgr_uicls:
    cmp w8, #1
    b.ne xgr_uinone
    adr x0, s_rui_cls
    b xgr_info1
xgr_uinone:
    adr x0, s_rui_none
    b xgr_info1

// one sanitised 64 B page of the expdb ring
xgr_expdb:
    stp x29, x30, [sp, #-0x90]!
    mov x29, sp
    sub w22, w21, #{REMOTE_CMD_EXPDB_BASE}
    {_mov32("w9", EXPDB_MAX_PAGES)}
    cmp w22, w9
    b.hs xgr_xbad
    lsl w10, w22, #6                    // page * 64
    {_mov32("w9", EXPDB_RING_OFF)}
    add w10, w10, w9
    ldr x9, [x19, #{API_BIO_OPEN}]
    cbz x9, xgr_xbad
    adr x0, s_rexpdb
    blr x9
    cbz x0, xgr_xbad
    mov x20, x0
    mov x0, x20
    add x1, sp, #0x50
    mov w2, w10
    mov w3, #{EXPDB_PAGE_SIZE}
    ldr x9, [x19, #{API_BIO_READ}]
    cbz x9, xgr_xclose
    blr x9
    mov x22, x0                         // bytes read
xgr_xclose:
    mov x0, x20
    ldr x9, [x19, #{API_BIO_CLOSE}]
    cbz x9, xgr_xbad
    blr x9
    cmp x22, #0
    b.le xgr_xbad
    cmp x22, #{EXPDB_PAGE_SIZE}
    b.hi xgr_xbad
    add x13, sp, #0x50
    mov  x14, sp
    mov x11, #0
xgr_san:
    cmp x11, x22
    b.hs xgr_san_done
    ldrb w12, [x13, x11]
    cmp w12, #0x20
    b.lo xgr_dot
    cmp w12, #0x7f
    b.lo xgr_keep
xgr_dot:
    mov w12, #0x2e
xgr_keep:
    strb w12, [x14, x11]
    add x11, x11, #1
    b xgr_san
xgr_san_done:
    strb wzr, [x14, x22]
    mov x0, x14
    ldr x9, [x19, #{API_INFO}]
    cbz x9, xgr_xbad
    blr x9
    mov w0, #1
    ldp x29, x30, [sp], #0x90
    b xg_epi
xgr_xbad:
    mov w0, #0
    ldp x29, x30, [sp], #0x90
    b xg_epi
"""


def _emit_draw_ui(work_slot: str) -> str:
    """draw_ui(w0=sel): full graphic repaint + display update."""
    body: list[str] = [
        """
// ---------------------------------------------------------------------------
// draw_ui(w0=sel).  x19=api, x23=fb, w24=width, w25=height, w26=stride.
// Uses w20=margin, w21=box_w, w22=sel, w27=table index, x28=y cursor
// (all caller-restored).
// ---------------------------------------------------------------------------
draw_ui:
    stp x29, x30, [sp, #-0x50]!
    str x19, [sp, #0x10]
    str x20, [sp, #0x18]
    str x21, [sp, #0x20]
    str x22, [sp, #0x28]
    str x27, [sp, #0x30]
    str x28, [sp, #0x38]
    mov w22, w0
    lsr w20, w24, #4
    sub w21, w24, w20, lsl #1
""",
        # background
        "    mov w0, #0\n    mov w1, #0\n    mov w2, w24\n    mov w3, w25\n",
        _color("w4", PAL_BG), "\n    bl fill_rect\n",
        # header band h/8
        "    mov w0, #0\n    mov w1, #0\n    mov w2, w24\n    lsr w3, w25, #3\n",
        _color("w4", PAL_BAND), "\n    bl fill_rect\n",
        # accent line
        "    mov w0, #0\n    lsr w1, w25, #3\n    mov w2, w24\n    mov w3, #6\n",
        _color("w4", PAL_ACCENT), "\n    bl fill_rect\n",
        # title (centred in the header band, scale 3)
        f"    sub w0, w24, #{_text_px(TITLE, TITLE_SCALE)}\n",
        "    lsr w0, w0, #1\n"
        f"    lsr w1, w25, #4\n    sub w1, w1, #{FONT_H * TITLE_SCALE // 2}\n",
        "    adr x2, s_title\n    mov w3, #%d\n" % TITLE_SCALE,
        _color("w4", PAL_TITLE), "\n    bl draw_text\n",
    ]

    # ---- rows: one draw_row() per stock entry (skips invalid entries) ------
    body.append(f"""
    mov w27, #0
du_row:
    cmp w27, #{MENU_TABLE_COUNT}
    b.hs du_update
    mov w0, w27
    cmp w22, w27
    cset w1, eq
    bl draw_row
    add w27, w27, #1
    b du_row
du_update:
""")

    foot_w = _text_px(FOOTER, FOOTER_SCALE)
    body.append(f"""
// ---- footer hint (bottom) ----
    sub w0, w24, #{foot_w}
    lsr w0, w0, #1
    lsr w13, w25, #3
    sub w1, w25, w13
    adr x2, s_foot
    mov w3, #{FOOTER_SCALE}
{_color("w4", PAL_FOOT)}
    bl draw_text
// ---- brand + slot line ----
    mov w0, w20
    lsr w13, w25, #4
    sub w1, w25, w13
    adr x2, s_brand
    mov w3, #{BRAND_SCALE}
{_mov32("w4", C_BRAND)}
    bl draw_text
// ---- display update ----
    mov w0, #0
    mov w1, #0
    mov w2, w24
    mov w3, w25
    ldr x9, [x19, #{API_DISP_UPD}]
    cbz x9, du_ret
    blr x9
du_ret:
    ldr x28, [sp, #0x38]
    ldr w27, [sp, #0x30]
    ldr x22, [sp, #0x28]
    ldr x21, [sp, #0x20]
    ldr x20, [sp, #0x18]
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x50
    ret
""")
    return "".join(body)


def _emit_rodata(work_slot: str) -> str:
    parts = ["\n    .balign 4\n"]
    parts.append(f's_title:  .asciz "{TITLE.decode()}"\n')
    parts.append(f's_foot:   .asciz "{FOOTER.decode()}"\n')
    parts.append(f's_brand1: .asciz "{BRAND1.decode()}"\n')
    parts.append(f's_brand2: .asciz "slot {work_slot}"\n')
    parts.append(f's_brand:  .asciz "LK-FORGE SLOT UI  slot {work_slot}"\n')
    parts.append(f's_slot_name: .asciz "{work_slot}"\n')
    parts.append('s_rpong:  .asciz "REMOTE:PONG_A64"\n')
    parts.append('s_rstat:  .asciz "REMOTE:STATUS_A64"\n')
    parts.append('s_rui_amb: .asciz "UI:AMBIENT_OK"\n')
    parts.append('s_rui_cls: .asciz "UI:CLASSIC_OK"\n')
    parts.append('s_rui_none: .asciz "UI:NONE"\n')
    parts.append('s_rexpdb: .asciz "expdb"\n')
    parts.append("\n    .balign 4\n")
    parts.append("pal_ambient:\n    .word " + ", ".join(
        f"0x{c:08X}" for c in PAL_AMBIENT) + "\n")
    parts.append("pal_classic:\n    .word " + ", ".join(
        f"0x{c:08X}" for c in PAL_CLASSIC) + "\n")
    parts.append("\n    .balign 16\n")
    parts.append(_db_blob("font_tbl", FONT_8X16))
    parts.append("\n")
    return "".join(parts)


def build_fbui_xaga_module(
    work_slot: str = "lk_a",
    *,
    stage_min: int = BOOT_PART_SIZE,
    stage_max: int = FB_STAGE_MAX,
) -> bytes:
    """Assemble the xaga fbui boot-menu slot module.

    ``stage_min`` / ``stage_max`` bound the RAM fastboot-boot staging buffer
    (defaults: the device's boot partition size and LK's max-download-size).
    """
    if work_slot not in ("lk_a", "lk_b"):
        raise ValueError(f"work_slot must be lk_a or lk_b, got {work_slot!r}")
    if stage_min <= 0 or stage_max <= 0 or stage_min > stage_max:
        raise ValueError(f"bad staging bounds {stage_min:#x}..{stage_max:#x}")
    src = "".join(
        (
            """
entry:
    stp x29, x30, [sp, #-0x60]!
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]
    mov x19, x2
    mov w20, w3
    mov x21, x4                         // arg: menu index/key code, or a 64-bit
                                        // pointer for EVT_FASTBOOT_BOOT
    ldr x9, [x19, #%d]
    cbz x9, xg_ret0
    ldr x22, [x9]
    cbz x22, xg_ret0
    ldr x23, [x22, #%d]
    cbz x23, xg_ret0
    ldr w24, [x22, #%d]
    ldr w25, [x22, #%d]
    cbz w24, xg_ret0
    cbz w25, xg_ret0
    lsl w26, w24, #%d
    ldr x27, [x19, #%d]
    cbz x27, xg_ret0

    // theme: boot_slot_loader stamped POLICY flags into ui_state.policy_flags
    // (+0x34); FLAG_UI_CLASSIC picks the mono palette, everything else stays on
    // the Ambient colours.  The pointer is parked in the RW scratch because no
    // callee-saved register is free in the drawing paths.
    ldr w9, [x27, #0x34]
    tst w9, #%d
    adr x10, pal_ambient
    adr x11, pal_classic
    csel x10, x11, x10, ne
%s    str  x10, [x9, #%d]

    cmp w20, #1
    b.eq xg_early
    cmp w20, #4
    b.eq xg_early                       // EVT_BOOT_BANNER: overlay after a stock repaint
    cmp w20, #2
    b.eq xg_logo
    cmp w20, #3
    b.eq xg_tick
    cmp w20, #%d
    b.eq xg_fbboot
    cmp w20, #%d
    b.eq xg_remote
    cmp w20, #%d
    b.eq xg_ticket
    b xg_ret0

xg_logo:
    str wzr, [x27, #%d]
    mov w9, #1
    str w9, [x27, #%d]
    mov w0, #0
    bl draw_ui
    b xg_ret1

xg_tick:
    ldr w9, [x27, #%d]
    cbz w9, xg_ret0
    tst w21, #0x100
    b.ne xg_ret1
    and w10, w21, #0xff
    ldr w9, [x27, #%d]
    cmp w9, w10
    b.eq xg_ret1
    str w10, [x27, #%d]
    mov w0, w9                          // old index
    mov w1, w10                         // new index
    bl animate_sel
    b xg_ret1

xg_ret0:
    mov w0, #0
    b xg_epi
xg_ret1:
    mov w0, #1
xg_epi:
    ldp x27, x28, [sp, #0x50]
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret
""" % (
                API_GD_PTR, GD_FRAME_ADDR, GD_WIDTH, GD_HEIGHT,
                2,  # lsl #2 == 4 bytes per pixel
                API_UI_STATE,
                FLAG_UI_CLASSIC,        # tst w9, #FLAG_UI_CLASSIC
                _scratch("x9"),         # scratch pointer -> active palette
                PAL_SCRATCH_OFF,
                EVT_FASTBOOT_BOOT,      # dispatch: cmp w20, #EVT_FASTBOOT_BOOT
                EVT_REMOTE_CMD,         # dispatch: cmp w20, #EVT_REMOTE_CMD
                EVT_ISSUE_TICKET,       # dispatch: cmp w20, #EVT_ISSUE_TICKET
                UI_SEL_OFF, UI_DRAWN_OFF,
                UI_DRAWN_OFF, UI_SEL_OFF, UI_SEL_OFF,
            ),
            _emit_helpers(),
            _emit_early_badge(),
            _emit_fbboot(stage_min, stage_max, work_slot),
            _emit_ticket(),
            _emit_remote(),
            _emit_draw_ui(work_slot),
            _emit_rodata(work_slot),
        )
    )
    enc, _cnt = _KS.asm(src, 0)
    if enc is None:
        raise RuntimeError("failed to assemble fbui_xaga module")
    return bytes(enc)


__all__ = ["build_fbui_xaga_module"]

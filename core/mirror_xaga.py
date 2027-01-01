#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/mirror_xaga.py -- xaga (xiaomi / MT6895 LK2) mirror-zone generator (Stage B1).

Pinned to ONE base image: the from-source `k6895v1_64` LK2 build whose `lk` payload is
byte-identical to `build-k6895v1_64/lk.bin`.  Every address below is either

  * read straight out of the linked `lk.elf` symbol table (VA - 0xFFFF000050F00000),
  * or a disassembly anchor (the `bl` site that we redirect), verified in lk.elf.lst.

What this module emits (mirror = 镜区, zero business logic):

  1. L1ApiTable (26 x u64, 208 B) @ bin 0x490 -- the frozen slot ABI.
  2. Block 3A POLICY-aware write guard @ bin 0x338 / 0x3C0:
       - helper  (x0 = work-slot label) -> POLICY flags (u32) or -1 when invalid
       - body    replaces `bl get_dl_policy` in cmd_flash_bio / cmd_erase_bio
         (x0 = partition name -> w0 = 1 allow / 0 deny; stock caller treats
          w0 == 0 as "partition is not writable" and goes down its fail path)
  3. Universal single-entry boot_slot_loader @ bin 0x560 (EVT_EARLY_INIT):
       replays drv_video_init(), verifies POLICY@work:0x7F0000 + SLTX@work:0x700000,
       memalign(2 MiB, 2 MiB + 64 KiB), flips the arena block to RO+X, calls
       slot_entry(base, len, &api_tbl, 1).
  4. dputc dispatcher + boot-banner dispatcher @ bin 0x8691C (hooks `bl platform_dputc`
     inside __debug_stdio_write).
  5. reboot ticket dispatcher @ bin 0x869C4 (hooks `bl mtk_wdt_set_restart_reason(2)`
     inside cmd_reboot_recovery_common) -> EVT_ISSUE_TICKET.
  6. L0 forced-fastboot gate @ bin 0x800 (hooks `bl get_boot_mode` inside
     `mt_boot_init`, bin 0xC9D8): crash catch + POLICY ticket / AUTO_BOOT
     channels, fail-closed into fastboot.  Stock non-zero boot modes (META,
     FACTORY, RECOVERY, KPOC, boot-menu picks) pass through untouched.
  7. L1 remote control @ bin 0xA00 (`oem stg1 remote 0x<hex>`, strict parse) ->
     EVT_REMOTE_CMD (7); the mirror also publishes `partition-size:expdb` so the
     standard `fastboot fetch expdb` works (LK's partition table omits expdb).
  8. L1 panic takeover @ bin 0xC00 (hooks `bl platform_halt` at the tail of
     `_panic`, bin 0x685E8): write the NONRST2 bootloader mark and reset instead
     of spinning forever without a watchdog.
  9. L2 Orange-State delay @ bin 0x86C00 (hooks `bl spin(5000000)` in BOTH boot
     warning screens, bins 0x5173C and 0x515B0): POLICY-gated 5 s -> 0.3 s.
 10. L2 reboot ticket @ bin 0x86D00 (hooks `bl platform_halt` at the end of
     `cmd_reboot`, bin 0x7188): EVT_ISSUE_TICKET before `fastboot reboot`.

Stage B1 intentionally does NOT wire the logo / tick (fastboot menu) entries, the
`oem stg1` hot-update command, `fetch:` readback or RAM `fastboot boot`: those need
additional anchors that are not verified yet.  The loader therefore only dispatches
EVT_EARLY_INIT and the tick entry does not exist yet (UI_STATE+0x04.. stays 0).
"""

from __future__ import annotations

import struct

from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

from core.policy import CAP_WRITE_GUARD
from core.slot_policy import DEFAULT_FALLBACK_SLOT, DEFAULT_WORK_SLOT, normalize_slot
from core.v23_patches import _enc_bl

ALIAS = 0xFFFF000050F00000
_KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

# ---------------------------------------------------------------- mirror caves
# All inside the three static all-zero runs of this payload
# (0x338..0x1000 / 0x187C..0x2400 / 0x8691C..0x87000); 4-byte aligned for code,
# 8-byte aligned for the API table.
BIN_GUARD_POL = 0x00338          # 0x338..0x3C0 (136 B max)
GUARD_POL_MAX = 136
BIN_GUARD_BODY = 0x003C0         # 0x3C0..0x490 (208 B max)
GUARD_BODY_MAX = 208
BIN_API_TBL = 0x00490            # 0x490..0x560 (208 B, 8-byte aligned)
BIN_LOADER = 0x00560             # 0x560..0xF00 (2464 B max)
LOADER_MAX = 0x00F00 - BIN_LOADER
BIN_GUARD_LOG = 0x00F00          # 0xF00..0x1000 (256 B max): guard_puts helper
BIN_FBGATE = 0x00800             # 0x800..0xF00: L0 forced-fastboot gate
FBGATE_MAX = 0x00F00 - BIN_FBGATE
BIN_REMOTE = 0x00A00             # 0xA00..0xF00: `oem stg1 remote <hex>` -> EVT_REMOTE_CMD
REMOTE_MAX = 0x00F00 - BIN_REMOTE
BIN_ORANGE_DELAY = 0x86C00       # 0x86C00..0x87000: L2 Orange-State delay shortening
ORANGE_DELAY_MAX = 0x87000 - BIN_ORANGE_DELAY
BIN_PANIC_TRAP = 0x00C00         # 0xC00..0xF00: L1 panic takeover -> diag fastboot
PANIC_TRAP_MAX = 0x00F00 - BIN_PANIC_TRAP
MTK_WDT_NONRST2_BOOT_BOOTLOADER = 3   # wdt.h: fastboot_check() looks for exactly this
HALT_ACTION_REBOOT = 1           # include/platform.h
HALT_REASON_SW_RESET = 7
BIN_DEBUG_WRITE = 0x84800        # __debug_stdio_write(fp, buf, len): print callbacks (log_store->expdb) + dputc
BIN_DPUTC = 0x8691C              # 0x8691C..0x86B00 (484 B max): dputc + banner dispatch
DPUTC_MAX = 0x86B00 - BIN_DPUTC
BIN_RBTICKET = 0x86B00           # 0x86B00..0x86B40 (64 B max)
RBTICKET_MAX = 0x86B40 - BIN_RBTICKET
BIN_RBTICKET2 = 0x86D00          # 0x86D00..0x87000: `fastboot reboot` ticket dispatch
RBTICKET2_MAX = 0x87000 - BIN_RBTICKET2
BIN_STG1 = 0x0187C               # 0x187C..0x1AD4: oem stg1 register + handler
STG1_MAX = 0x2400 - BIN_STG1
BIN_FETCH = 0x01D00              # 0x1D00..0x2400: `fetch:` partition readback handler
FETCH_MAX = 0x2400 - BIN_FETCH
FETCH_CHUNK = 0xFFF              # published `max-fetch-size`.  Two hard limits
#                                  measured on device: (a) one USB IN request
#                                  above 0x1000 bytes slips bytes inside the
#                                  bulk transfer (0x1FFF / 0x3FFF both corrupt,
#                                  0xFFF is byte-exact over an 8 MiB read), and
#                                  (b) a length that is a multiple of 512 ends
#                                  with a ZLP the host reads as an empty
#                                  response.  0xFFF satisfies both.
BIN_MENU = 0x01C00               # 0x1C00..0x2400 (2048 B max, cave B tail): menu logo/tick hooks
MENU_MAX = 0x2400 - BIN_MENU
MENU_LOGO_OFF = 0x00             # entry offsets inside the blob (asserted below)
MENU_TICK_OFF = 0x3C
MENU_KEY_OFF = 0x68
BIN_FBOOT = 0x02100              # 0x2100..0x2400: `boot` RAM fastboot-boot forwarding stub
FBOOT_MAX = 0x2400 - BIN_FBOOT
EVT_FASTBOOT_BOOT = 5            # slot event number for a staged RAM boot image
EVT_REMOTE_CMD = 7               # host remote control (L1): PING/STATUS/UI/EXPDB
EXPDB_PART_SIZE = 0x8000000      # xaga `expdb` = 128 MiB; LK's partition table
#                                  does not publish it, so the mirror publishes
#                                  `partition-size:expdb` itself (host `fastboot
#                                  fetch expdb` needs it before it will fetch)

# ---------------------------------------------------------------- hook anchors
# (call-site bin, original target bin); every expect/write is an AArch64 `bl`.
BIN_VINIT_CALL = 0x02768         # platform_init: bl drv_video_init
BIN_VINIT_ORIG = 0x39520
BIN_DPUTC_CALL = 0x84888         # __debug_stdio_write: bl platform_dputc
BIN_DPUTC_ORIG = 0x1CF00
BIN_RBTICKET_CALL = 0x067E0      # cmd_reboot_recovery_common: bl mtk_wdt_set_restart_reason
BIN_RBTICKET_ORIG = 0x39880
BIN_RBTICKET2_CALL = 0x07188     # cmd_reboot (`fastboot reboot`): bl platform_halt(REBOOT, POR)
BIN_RBTICKET2_ORIG = 0x1D040     # == platform_halt
BIN_GUARD_FLASH_CALL = 0x0915C   # cmd_flash_bio: bl get_dl_policy
BIN_GUARD_ERASE_CALL = 0x08650   # cmd_erase_bio: bl get_dl_policy
BIN_GUARD_ORIG_FN = 0x08620      # get_dl_policy
BIN_REG_CALL = 0x08584           # register_flash_commands: bl fastboot_register("download:")
BIN_UPDATE_MENU = 0x0B1C0        # update_menu(int sel) -- fastboot text menu redraw
BIN_MENU_LOGO_CALL = 0x0B3CC     # boot_menu_select: bl update_menu(0) (first paint)
BIN_MENU_KEY_CALL = 0x0B3E4      # boot_menu_select: bl detect_key(MENU key) poll loop
BIN_MENU_UPD1_CALL = 0x0B4C4     # boot_menu_select: bl update_menu(sel) after key
BIN_MENU_UPD2_CALL = 0x0B4E0     # boot_menu_select: bl update_menu(sel) after key
BIN_MENU_UPD3_CALL = 0x0B544     # boot_menu_select: bl update_menu(0) on wrap-around
BIN_DETECT_KEY = 0x21720         # detect_key(enum key_index)
BIN_GET_BOOT_MODE_CALL = 0x0C9D8 # mt_boot_init: bl get_boot_mode (decision input)
BIN_PANIC_HALT_CALL = 0x685E8    # _panic tail: bl platform_halt(HALT, SW_PANIC)
BIN_PANIC_HALT_ORIG = 0x1D040    # == BIN_MTK_HALT
BIN_GET_BOOT_MODE = 0x0AEE0      # get_boot_mode(void) -> g_boot_mode byte
BIN_G_BOOT_MODE = 0x0F325C       # g_boot_mode (1 B, .bss)
BIN_ORANGE_WDT_CALL = 0x51730    # Orange-State boot warning: bl wdt kick, just before the 5 s delay
BIN_ORANGE_DELAY_CALL = 0x5173C  # Orange-State screen (state==2): bl spin(5 s)
BIN_ORANGE_DELAY_CALL2 = 0x515B0 # the other warning screen (state 1/3): bl spin(5 s)
BIN_SPIN = 0x68540               # spin(uint32_t usecs) -- lib/debug/debug.c
ORANGE_SHORT_US = 300000         # 0.3 s when lk-forge owns the boot UI (POLICY SLOT_EXEC)
BIN_WDT_KICK = 0x399E0           # mtk_wdt kick helper used by the warning screens

# ---------------------------------------------------------------- LK primitives
# Function bins (VA = ALIAS + bin)
BIN_INFO = 0x05920               # fastboot_info
BIN_FASTBOOT_FAIL = 0x059C0      # fastboot_fail
BIN_OKAY = 0x05A20               # fastboot_okay
BIN_CMD_DOWNLOAD = 0x08980       # cmd_download (reused as the `stage:` handler)
BIN_BIO_OPEN_LABEL = 0x675A0     # bio_open_by_label(const char *label)
BIN_BIO_READ = 0x676A0           # bio_read(dev, buf, off, len)
BIN_BIO_WRITE = 0x67A80          # bio_write(dev, buf, off, len)
BIN_BIO_CLOSE = 0x67560          # bio_close(dev)
BIN_MEMALIGN = 0x68B00           # memalign(boundary, size)
BIN_FREE = 0x68C20               # free(void *ptr)
BIN_KEY_PRESSED = 0x21720        # detect_key(enum key_index)
BIN_DISP_UPD = 0x4D8E0           # mt_disp_update(x, y, w, h)
BIN_MTK_HALT = 0x1D040           # platform_halt(action, reason)
BIN_SET_NONRST2 = 0x39880        # mtk_wdt_set_restart_reason(mode)
BIN_CUR_TIME = 0x0E900           # current_time()
BIN_VIDEO_PUTC = 0x391E0         # video_putc(char)
BIN_VIDEO_CLS = 0x394C0          # video_clear_screen()
BIN_CRC32 = 0x52AE0              # crc32(crc, buf, len)
BIN_BOOT_REASON = 0x02BC0        # platform_get_boot_reason(void) -> w0
BIN_MBOOT_EXP_TYPE = 0x169C0     # mboot_params_get_exp_type(u32 *out) -> 1 ok
BIN_MBOOT_WDT_STATUS = 0x16980   # mboot_params_get_wdt_status(u32 *out) -> 1 ok
BIN_STRNCMP = 0x6B4E0            # strncmp(a, b, n)
BIN_FASTBOOT_REG = 0x056A0       # fastboot_register(name, fn, ...)
BIN_FASTBOOT_PUBLISH = 0x05780   # fastboot_publish(name, value)
BIN_RESP_SEND = 0x0A240          # fastboot response send (buf, len)
BIN_CMD_CONTINUE = 0x072C0       # cmd_continue: fastboot_okay + fastboot_exit + notify_boot_linux

# AvbOps instance owned by avb_hal.c (`AvbOps ops` in .data, VA = ALIAS + bin).
# Field +0x20 is `get_preloaded_partition`; the stock image leaves it NULL, and
# slot modules install their RAM-boot callback there (see core/fbui_xaga.py).
AVB_OPS_VA = 0xFFFF000050FC33B0   # &ops   (bin 0xC33B0)
AVB_PRELOAD_VA = AVB_OPS_VA + 0x20   # &ops.get_preloaded_partition (bin 0xC33D0)

# Globals (full VA)
VA_UI_STATE = 0xFFFF000050FD1000   # 64 B scratch inside .bss prebss padding (unreferenced page)
VA_GD = 0xFFFF00005101D730         # pGD (struct GraphicDevice *)
VA_FBBASE = 0xFFFF0000510203F8     # g_fb_base
VA_VARLIST = 0xFFFF000050FF20A8    # varlist
VA_BOOT_REASON = 0xFFFF000050FF2044
VA_RC_BASE = 0xFFFF000051009540    # rc_set_flag block
VA_LOG_HDR = 0xFFFF000050FFBC08    # log_header
VA_LOG_BUF = 0xFFFF000050FFBC00    # pbuff
VA_TOPRGU = 0xFFFF00001C007000     # RGU_BASE

API_MAGIC = 0x0000315650414B4C     # "LKAPV1\0\0"

# STG1RUN payload prefix: staged with `fastboot stage`, executed by `oem stg1 r`.
STG1_MAGIC = b"STG1RUN\x00"
STG1_MAGIC_U64 = int.from_bytes(STG1_MAGIC, "little")

# UI_STATE sits at 0x50FD1000, i.e. in the .bss *prebss* gap between
# arm64_kernel_translation_table (0x50FD0000..+0x1000) and __post_prebss_bss_start
# (0x50FF2000).  start.S only zeroes the 4 KiB L1 table, so this page holds stale
# DRAM at entry -- on a warm reboot that is whatever Android left behind.  A magic
# word written by the loader is therefore the only way for the dputc dispatcher to
# tell "initialised" from "garbage" (garbage in +0x38 otherwise becomes a blr
# target and halts BL33 silently -> 9 s WDT -> AEE-LK black screen).
UI_MAGIC_OFF = 0x40
UI_STATE_MAGIC = 0x3145544154535847   # "XGSTATE1" (LE bytes)


def _mov64(reg: str, value: int) -> str:
    """Emit movz/movk sequence for an arbitrary 64-bit constant."""
    parts = [(value >> (16 * i)) & 0xFFFF for i in range(4)]
    out = [f"movz {reg}, #{parts[0]}"]
    for i in range(1, 4):
        if parts[i]:
            out.append(f"movk {reg}, #{parts[i]}, lsl #{16 * i}")
    return "\n    ".join(out)

# POLICY / SLTX live at the standard ARM64 slot-area offsets.
POLICY_OFF = 0x7F0000
SLTX_OFF = 0x700000

API_TABLE_QWORDS = [
    API_MAGIC,                     # +0x00 magic (bits[63:48] = cap_flags)
    ALIAS + BIN_INFO,              # +0x08 info
    ALIAS + BIN_BIO_OPEN_LABEL,    # +0x10 bio_open
    ALIAS + BIN_BIO_READ,          # +0x18 bio_read
    ALIAS + BIN_BIO_CLOSE,         # +0x20 bio_close
    VA_GD,                         # +0x28 gd_ptr
    VA_FBBASE,                     # +0x30 fbbase_ptr
    ALIAS + BIN_DISP_UPD,          # +0x38 disp_update
    VA_VARLIST,                    # +0x40 varlist_ptr
    ALIAS + BIN_KEY_PRESSED,       # +0x48 key_pressed
    0,                             # +0x50 pwr_seq_ptr (xaga has no vendor counter -> 0)
    VA_LOG_HDR,                    # +0x58 log_hdr_ptr
    VA_LOG_BUF,                    # +0x60 log_buf_ptr
    VA_BOOT_REASON,                # +0x68 boot_reason_ptr
    VA_RC_BASE,                    # +0x70 rc_base
    ALIAS + BIN_MTK_HALT,          # +0x78 mtk_halt
    ALIAS + BIN_SET_NONRST2,       # +0x80 set_nonrst2
    ALIAS + BIN_BIO_WRITE,         # +0x88 bio_write
    ALIAS + BIN_CUR_TIME,          # +0x90 current_time
    VA_UI_STATE,                   # +0x98 ui_state (64 B shared state)
    VA_TOPRGU,                     # +0xA0 wdt_base
    ALIAS + BIN_VIDEO_PUTC,        # +0xA8 video_putc
    ALIAS + BIN_VIDEO_CLS,         # +0xB0 video_cls
    0,                             # +0xB8 video_ctx (no Z8-shaped struct on xaga -> 0)
    ALIAS + BIN_MEMALIGN,          # +0xC0 memalign
    ALIAS + BIN_FASTBOOT_FAIL,     # +0xC8 fastboot_fail
]


def build_api_table(cap_flags: int = 0) -> bytes:
    """Build the 208 B L1ApiTable; slot 0 high 16 bits carry runtime cap_flags ([api+0x06])."""
    q0 = API_MAGIC | ((int(cap_flags) & 0xFFFF) << 48)
    words = [q0] + API_TABLE_QWORDS[1:]
    blob = b"".join(struct.pack("<Q", v) for v in words)
    assert len(blob) == 208, len(blob)
    return blob


def build_guard(work_slot: str = DEFAULT_WORK_SLOT,
                fallback_slot: str = DEFAULT_FALLBACK_SLOT) -> tuple[bytes, bytes]:
    """Assemble the POLICY-aware write guard (helper + body).

    Helper (bin@BIN_GUARD_POL): x0 = work-slot label -> x0 = POLICY flags (u32) or -1.
    Body   (bin@BIN_GUARD_BODY): replaces `bl get_dl_policy`; x0 = partition name ->
      w0 = 1 (allowed) / 0 (denied).  Stock caller fails the command on w0 == 0, so
      every path is fail-closed without needing a custom fail epilogue.
    Each decision also prints `[xg]A <name>` / `[xg]D <name>` through
    __debug_stdio_write (bin@BIN_GUARD_LOG helper), the same stdio backend dprintf uses:
    its registered print callbacks copy the line into the expdb log ring.
    """
    work_slot = normalize_slot(work_slot)
    fallback_slot = normalize_slot(fallback_slot)
    if work_slot == fallback_slot:
        raise ValueError("work_slot and fallback_slot must differ")

    pol_src = f"""
    stp x19, x30, [sp, #-0x40]!
    bl #{ALIAS + BIN_BIO_OPEN_LABEL}
    cbz x0, grp_fail
    mov x19, x0
    add x1, sp, #0x20
    movz x2, #0x7f, lsl #16
    mov x3, #32
    bl #{ALIAS + BIN_BIO_READ}
    str x0, [sp, #0x10]
    mov x0, x19
    bl #{ALIAS + BIN_BIO_CLOSE}
    ldr x8, [sp, #0x10]
    cmp x8, #32
    b.ne grp_fail
    ldr x8, [sp, #0x20]
    movz x9, #0x4C50
    movk x9, #0x5943, lsl #16
    movk x9, #1, lsl #32
    cmp x8, x9
    b.ne grp_fail
    mov w0, #0
    add x1, sp, #0x20
    mov w2, #28
    bl #{ALIAS + BIN_CRC32}
    ldr w8, [sp, #0x3C]
    cmp w0, w8
    b.ne grp_fail
    ldr w0, [sp, #0x28]
    b grp_done
grp_fail:
    mov x0, #-1
grp_done:
    ldp x19, x30, [sp], #0x40
    ret
"""
    enc_pol, _ = _KS.asm(pol_src, addr=ALIAS + BIN_GUARD_POL)
    pol_blob = bytes(enc_pol)
    if len(pol_blob) > GUARD_POL_MAX:
        raise ValueError(f"guard_policy_read {len(pol_blob)} B > {GUARD_POL_MAX} B")

    s_pre = b"preloader\x00"
    s_fb = fallback_slot.encode("ascii") + b"\x00"
    s_wk = work_slot.encode("ascii") + b"\x00"
    s_allow = b"[xg]A \x00"
    s_deny = b"[xg]D \x00"

    def _db(bs: bytes) -> str:
        return ".byte " + ", ".join(str(b) for b in bs)

    body_src = f"""
    stp x29, x30, [sp, #-0x30]!
    stp x19, x20, [sp, #0x10]
    str x21, [sp, #0x20]
    mov x19, x0
    bl #{ALIAS + BIN_GUARD_ORIG_FN}
    tbz w0, #0, g_deny
    mov x0, x19
    adr x1, s_g_pre
    mov w2, #9
    bl #{ALIAS + BIN_STRNCMP}
    mov w21, #9
    cbz w0, g_chk
    mov x0, x19
    adr x1, s_g_fb
    mov w2, #{len(s_fb)}
    bl #{ALIAS + BIN_STRNCMP}
    mov w21, #8
    cbz w0, g_chk
g_allow:
    mov w0, #1
    b g_out
g_chk:
    adr x0, s_g_wk
    bl #{ALIAS + BIN_GUARD_POL}
    tbnz x0, #63, g_deny
    lsr w8, w0, w21
    tbz w8, #0, g_allow
g_deny:
    mov w0, #0
g_out:
    mov w20, w0
    cbz w0, g_log_deny
    adr x1, s_g_allow
    b g_log_go
g_log_deny:
    adr x1, s_g_deny
g_log_go:
    mov x2, x19
    bl #{ALIAS + BIN_GUARD_LOG}
    mov w0, w20
    ldr x21, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret
    .balign 4
s_g_pre:
    {_db(s_pre)}
s_g_fb:
    {_db(s_fb)}
s_g_wk:
    {_db(s_wk)}
s_g_allow:
    {_db(s_allow)}
s_g_deny:
    {_db(s_deny)}
    .balign 4
"""
    enc_body, _ = _KS.asm(body_src, addr=ALIAS + BIN_GUARD_BODY)
    body_blob = bytes(enc_body)
    if len(body_blob) > GUARD_BODY_MAX:
        raise ValueError(f"guard_body {len(body_blob)} B > {GUARD_BODY_MAX} B")
    return pol_blob, body_blob


def build_guard_log() -> bytes:
    """Assemble guard_puts @ bin@BIN_GUARD_LOG: x1 = tag, x2 = name -> "tag+name+\n"

    Builds one line in a stack buffer (tag + up to 56 name bytes + '\n') and hands it
    to __debug_stdio_write (bin@BIN_DEBUG_WRITE), the stdio backend dprintf uses: its
    registered print callbacks (log_store_cb) copy the line into the expdb log ring,
    then it replays each byte to platform_dputc (UART).  Calling platform_dputc
    directly would only reach UART and never land in expdb.
    """
    src = f"""
guard_puts:
    stp x29, x30, [sp, #-0x60]!
    stp x19, x20, [sp, #0x10]
    mov x29, sp
    add x19, sp, #0x20
    mov x20, x19
gp_tag:
    ldrb w0, [x1], #1
    cbz w0, gp_name
    strb w0, [x19], #1
    b gp_tag
gp_name:
    ldrb w0, [x2], #1
    cbz w0, gp_end
    sub x8, x19, x20
    cmp x8, #62
    b.hs gp_end
    strb w0, [x19], #1
    b gp_name
gp_end:
    mov w0, #10
    strb w0, [x19], #1
    sub x2, x19, x20
    mov x1, x20
    mov x0, #0
    bl #{ALIAS + BIN_DEBUG_WRITE}
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_GUARD_LOG)
    if enc is None:
        raise RuntimeError("failed to assemble guard_puts")
    code = bytes(enc)
    limit = 0x1000 - BIN_GUARD_LOG
    if len(code) > limit:
        raise ValueError(f"guard_puts {len(code)} B > {limit} B")
    return code


def build_loader(work_slot: str = DEFAULT_WORK_SLOT) -> bytes:
    """Assemble the single-entry boot_slot_loader at bin@BIN_LOADER.

    Entry 0 (bin@BIN_LOADER) replaces `bl drv_video_init` in platform_init.
    UI_STATE (64 B @ VA_UI_STATE):
      +0x00 u32 loaded       (0=init, 1=ready, 2=disabled)
      +0x04 u32 sel
      +0x08 u32 dlg_open
      +0x0C u32 dlg_choice
      +0x10 u32 last_pwr_seq
      +0x14 u32 last_vol_up
      +0x18 u32 last_vol_dn
      +0x1C u32 drawn
      +0x20 u64 slot_base    (2 MiB-aligned RO+X arena)
      +0x28 u64 slot_entry
      +0x30 u32 slot_len
      +0x34 u32 policy_flags
      +0x38 u64 dputc_cb
    """
    work_slot = normalize_slot(work_slot)
    src = f"""
    b early_boot_entry

early_boot_entry:
    stp x29, x30, [sp, #-0x80]!
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]

    // 1) Clear the whole UI_STATE and install the magic BEFORE anything can print.
    //    platform_init runs several _printf() calls before this hook, and the
    //    dputc dispatcher reads UI_STATE+0x38 -- on a warm reboot that page is
    //    stale DRAM, so the magic is what keeps the dispatcher from calling it.
    adrp x19, #{VA_UI_STATE & ~0xFFF}
    add  x19, x19, #{VA_UI_STATE & 0xFFF}
    stp xzr, xzr, [x19, #0x00]
    stp xzr, xzr, [x19, #0x10]
    stp xzr, xzr, [x19, #0x20]
    stp xzr, xzr, [x19, #0x30]
    stp xzr, xzr, [x19, #{UI_MAGIC_OFF}]
    {_mov64("x8", UI_STATE_MAGIC)}
    str  x8, [x19, #{UI_MAGIC_OFF}]

    // 2) Replay stock drv_video_init() and preserve its return value
    bl #{ALIAS + BIN_VINIT_ORIG}
    str x0, [sp, #0x68]

    // 3) Open the declared work slot once for both POLICY and SLTX
    adr  x0, s_lkb
    bl #{ALIAS + BIN_BIO_OPEN_LABEL}
    cbz  x0, early_disable
    mov  x21, x0

    // 4) Read & verify POLICY @ work_slot:0x7F0000
    add  x1, sp, #0x40
    movz x2, #0x7F, lsl #16
    mov  x3, #32
    bl #{ALIAS + BIN_BIO_READ}
    cmp  x0, #32
    b.ne close_disable
    ldr  x8, [sp, #0x40]
    movz x9, #0x4C50
    movk x9, #0x5943, lsl #16
    movk x9, #1, lsl #32
    cmp  x8, x9
    b.ne close_disable
    mov  w0, #0
    add  x1, sp, #0x40
    mov  w2, #28
    bl #{ALIAS + BIN_CRC32}
    ldr  w9, [sp, #0x5C]
    cmp  w0, w9
    b.ne close_disable
    ldr  w8, [sp, #0x48]
    tbz  w8, #0, close_disable         // POLICY_FLAG_SLOT_EXEC must be set
    str  w8, [x19, #0x34]

    // 5) Read & verify SLTX header @ work_slot:0x700000
    mov  x0, x21
    add  x1, sp, #0x40
    movz x2, #0x70, lsl #16
    mov  x3, #32
    bl #{ALIAS + BIN_BIO_READ}
    cmp  x0, #32
    b.ne close_disable
    ldr  w8, [sp, #0x40]
    movz w9, #0x4C53
    movk w9, #0x5854, lsl #16
    cmp  w8, w9
    b.ne close_disable
    ldr  w8, [sp, #0x44]
    cmp  w8, #1
    b.ne close_disable
    mov  w0, #0
    add  x1, sp, #0x40
    mov  w2, #0x18
    bl #{ALIAS + BIN_CRC32}
    ldr  w9, [sp, #0x58]
    cmp  w0, w9
    b.ne close_disable

    ldr  w22, [sp, #0x4C]              // body_len
    ldr  w23, [sp, #0x50]              // entry_off
    ldr  w24, [sp, #0x54]              // body_crc32
    cmp  w22, #4
    b.lo close_disable
    movz w9, #1, lsl #16               // max 64 KiB
    cmp  w22, w9
    b.hi close_disable
    cmp  w23, w22
    b.hs close_disable

    // 6) Allocate exclusive 2 MiB-aligned arena (2 MiB RO+X + 64 KiB RW scratch)
    movz x0, #0x20, lsl #16
    movz x1, #0x21, lsl #16
    bl #{ALIAS + BIN_MEMALIGN}
    cbz  x0, close_disable
    tst  x0, #0x1FFFFF
    b.ne close_disable
    mov  x20, x0

    // 7) Read the SLTX body into the arena, close the slot, verify body CRC32
    mov  x0, x21
    mov  x1, x20
    movz x2, #0x70, lsl #16
    add  x2, x2, #32
    mov  x3, x22
    bl #{ALIAS + BIN_BIO_READ}
    str  x0, [sp, #0x60]
    mov  x0, x21
    bl #{ALIAS + BIN_BIO_CLOSE}
    ldr  x8, [sp, #0x60]
    cmp  x8, x22
    b.ne early_disable

    mov  w0, #0
    mov  x1, x20
    mov  w2, w22
    bl #{ALIAS + BIN_CRC32}
    cmp  w0, w24
    b.ne early_disable

    // 8) Clean D-cache over [x20, x20 + x22)
    mov  x12, x20
    add  x13, x20, x22
dc_lp:
    dc civac, x12
    add  x12, x12, #0x40
    cmp  x12, x13
    b.lo dc_lp
    dsb sy

    // 9) Walk TTBR1_EL1 and flip ONLY this 2 MiB L2 block to RO+X
    mrs  x1, ttbr1_el1
    and  x3, x1, #0xfffffffff000
    mrs  x2, tcr_el1
    ubfx x2, x2, #16, #6
    mov  x8, #55
    sub  x8, x8, x2
    movz x6, #0xFFFF, lsl #48
wlk_lp:
    lsr  x5, x20, x8
    and  x5, x5, #0x1FF
    add  x11, x3, x5, lsl #3
    add  x11, x11, x6
    ldr  x7, [x11]
    and  x9, x7, #3
    cmp  x9, #1
    b.eq wlk_blk
    cmp  x9, #3
    b.ne early_disable
    and  x3, x7, #0xfffffffff000
    sub  x8, x8, #9
    cmp  x8, #12
    b.hs wlk_lp
    b    early_disable

wlk_blk:
    and  x7, x7, #0xff9fffffffffffff      // clear PXN & UXN
    orr  x7, x7, #0x80                    // set AP[2] (RO+X)
    str  x7, [x11]
    dsb  sy
    tlbi vmalle1
    dsb  sy
    ic   ialluis
    dsb  sy
    isb

    // 10) Commit UI_STATE and dispatch EVT_EARLY_INIT (x3 = 1)
    str  x20, [x19, #0x20]
    add  x9, x20, x23
    str  x9,  [x19, #0x28]
    str  w22, [x19, #0x30]
    mov  w8, #1
    str  w8,  [x19, #0x00]

    mov  x0, x20
    mov  w1, w22
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    mov  w3, #1                           // EVT_EARLY_INIT
    blr  x9
    b    early_ret

close_disable:
    mov  x0, x21
    bl #{ALIAS + BIN_BIO_CLOSE}
early_disable:
    mov  w8, #2
    str  w8, [x19, #0x00]
early_ret:
    ldr  x0, [sp, #0x68]
    ldp  x23, x24, [sp, #0x30]
    ldp  x21, x22, [sp, #0x20]
    ldp  x19, x20, [sp, #0x10]
    ldp  x29, x30, [sp], #0x80
    ret

    .balign 4
s_lkb:
    .asciz "{work_slot}"
    .balign 4
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_LOADER)
    if enc is None:
        raise RuntimeError("failed to assemble boot_slot_loader")
    code = bytes(enc)
    if len(code) > LOADER_MAX:
        raise ValueError(f"boot_slot_loader {len(code)} B > {LOADER_MAX} B")
    return code


def build_dputc_dispatch() -> tuple[bytes, int]:
    """Assemble the dputc dispatcher + slot event dispatcher at bin@BIN_DPUTC."""
    src_dputc = f"""
dputc_dispatch:
    stp x29, x30, [sp, #-0x30]!
    stp x19, x20, [sp, #0x10]
    str x21, [sp, #0x20]

    mov  w19, w0
    bl #{ALIAS + BIN_DPUTC_ORIG}          // always replay platform_dputc(ch) first

    adrp x20, #{VA_UI_STATE & ~0xFFF}
    add  x20, x20, #{VA_UI_STATE & 0xFFF}
    ldr  w8, [x20, #0x00]                 // loaded must be 1 (slot ready)
    cmp  w8, #1
    b.ne dputc_ret
    {_mov64("x9", UI_STATE_MAGIC)}
    ldr  x10, [x20, #{UI_MAGIC_OFF}]      // magic written by boot_slot_loader
    cmp  x10, x9
    b.ne dputc_ret
    ldr  x21, [x20, #0x38]                // dputc_cb registered by slot module
    cbz  x21, dputc_ret

    str  xzr, [x20, #0x38]                // re-entrancy lock
    mov  w0, w19
    mov  x1, x20
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    blr  x21
    cbnz w0, dputc_ret                    // non-zero -> slot self-disarms
    str  x21, [x20, #0x38]

dputc_ret:
    ldr  x21, [sp, #0x20]
    ldp  x19, x20, [sp, #0x10]
    ldp  x29, x30, [sp], #0x30
    ret
"""
    enc1, _ = _KS.asm(src_dputc, addr=ALIAS + BIN_DPUTC)
    if enc1 is None:
        raise RuntimeError("failed to assemble dputc_dispatch")
    c1 = bytes(enc1)
    banner_off = len(c1)

    src_banner = f"""
boot_banner_dispatch:
    mov w3, #4                            // EVT_BOOT_BANNER
slot_event_dispatch:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov w4, w0                            // x4 = arg (boot_mode / remote cmd)
    mov w0, #0                            // fail-closed default: "not handled"
                                          // (the slot's blr result overwrites it)
    adrp x19, #{VA_UI_STATE & ~0xFFF}
    add  x19, x19, #{VA_UI_STATE & 0xFFF}
    ldr  w8, [x19, #0x00]
    cmp  w8, #1
    b.ne bb_ret
    {_mov64("x9", UI_STATE_MAGIC)}
    ldr  x10, [x19, #{UI_MAGIC_OFF}]
    cmp  x10, x9
    b.ne bb_ret
    ldr  x0, [x19, #0x20]
    ldr  w1, [x19, #0x30]
    ldr  x9, [x19, #0x28]
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    blr  x9
bb_ret:
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret
"""
    enc2, _ = _KS.asm(src_banner, addr=ALIAS + BIN_DPUTC + banner_off)
    if enc2 is None:
        raise RuntimeError("failed to assemble boot_banner_dispatch")
    code = c1 + bytes(enc2)
    if len(code) > DPUTC_MAX:
        raise ValueError(f"dputc+banner {len(code)} B > {DPUTC_MAX} B")
    return code, banner_off


def build_reboot_ticket_dispatch(slot_dispatch_bin: int) -> bytes:
    """Assemble the reboot-fastboot/recovery ticket dispatcher at bin@BIN_RBTICKET.

    Replaces `bl mtk_wdt_set_restart_reason` (w0 = 2) inside cmd_reboot_recovery_common:
    replays the stock call, then dispatches EVT_ISSUE_TICKET (3) to the slot module.
    """
    src = f"""
reboot_ticket_dispatch:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov w19, w0                           // preserve mode arg (2)
    bl  #{ALIAS + BIN_SET_NONRST2}        // replay stock set_nonrst2(2)
    mov w0, w19                           // arg = mode (2)
    mov w3, #6                            // EVT_ISSUE_TICKET
    bl  #{ALIAS + slot_dispatch_bin}      // fail-closed no-op when loaded != 1
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_RBTICKET)
    if enc is None:
        raise RuntimeError("failed to assemble reboot_ticket_dispatch")
    code = bytes(enc)
    if len(code) > RBTICKET_MAX:
        raise ValueError(f"reboot_ticket_dispatch {len(code)} B > {RBTICKET_MAX} B")
    return code


def build_reboot_ticket_dispatch2(slot_dispatch_bin: int) -> bytes:
    """Assemble the `fastboot reboot` ticket dispatcher at bin@BIN_RBTICKET2.

    `cmd_reboot` ends with `platform_halt(HALT_ACTION_REBOOT, HALT_REASON_POR)`
    (bin 0x7188).  Hooking that call site lets a slot module issue one boot
    ticket (`EVT_ISSUE_TICKET`) on the way out, which is what makes the L0 gate
    usable: with `FLAG_AUTO_BOOT` clear the gate only lets a boot through when
    `POLICY.boot_ticket > 0`, so "I am in fastboot and I say reboot" has to buy
    exactly that one boot.  Without this hook the gate would bounce the device
    straight back to fastboot and `fastboot reboot` would look broken.

    The trampoline preserves both platform_halt arguments (w0 = action,
    w1 = reason), dispatches EVT_ISSUE_TICKET (6) with arg 0, then replays the
    stock call.  platform_halt never returns -- the trailing `b .` only exists so
    a broken stub cannot fall through into the caller's `udf` padding.
    """
    src = f"""
reboot_ticket_dispatch2:
    stp x29, x30, [sp, #-0x20]!
    stp x19, x20, [sp, #0x10]
    mov w19, w0                           // HALT_ACTION_REBOOT (1)
    mov w20, w1                           // HALT_REASON_POR   (1)
    mov w0, #0                            // arg = 0 (unused by EVT 6)
    mov w3, #6                            // EVT_ISSUE_TICKET
    bl  #{ALIAS + slot_dispatch_bin}      // fail-closed no-op when loaded != 1
    mov w0, w19
    mov w1, w20
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    b   #{ALIAS + BIN_MTK_HALT}           // stock reboot (does not return)
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_RBTICKET2)
    if enc is None:
        raise RuntimeError("failed to assemble reboot_ticket_dispatch2")
    code = bytes(enc)
    if len(code) > RBTICKET2_MAX:
        raise ValueError(
            f"reboot_ticket_dispatch2 {len(code)} B > {RBTICKET2_MAX} B")
    return code


def build_stg1(expdb_part_size: int = EXPDB_PART_SIZE) -> bytes:
    """Assemble the `oem stg1` register trampoline + handler at bin@BIN_STG1.

    Registration: replaces the `bl fastboot_register` for `download:` inside
    register_flash_commands -- the trampoline replays that stock call untouched and
    then adds two prefixes of its own:

      * `oem stg1`  -> stg1_entry     (allowed_when_security_on=1, forbidden_when_lock=1)
      * `stage:`    -> cmd_download   (AOSP `fastboot stage` sends `stage:<len>`, and
                                       LK2 names it `download:`; same handler)

    Handler (x0 = arg, x1 = download_base, x2 = download_size, per fastboot.c):
      `oem stg1 r`  -> require the 8-byte STG1RUN magic, copy the staged code into a
                       dedicated 2 MiB-aligned arena, flip THAT 2 MiB block to RO+X
                       and blr it with x0 = L1ApiTable, x1 = copy, w2 = size.
      anything else -> fastboot_fail("LKF: stg1 r")  (fail-closed).

    Why the PTE flip: LK runs with SCTLR_EL1.WXN=1, so *any writable* page is
    execute-never -- both the fastboot download buffer and the heap fault on
    instruction fetch ("instruction abort ... permission fault").  The block has to
    be read-only to become executable, exactly like boot_slot_loader does for its
    arena.  The original PTE is restored before free().
    """
    dl_half_lo = (ALIAS + BIN_CMD_DOWNLOAD) & 0xFFF
    dl_page = (ALIAS + BIN_CMD_DOWNLOAD) & ~0xFFF
    src = f"""
stg1_register:
    stp x29, x30, [sp, #-0x10]!
    bl #{ALIAS + BIN_FASTBOOT_REG}         // replay stock fastboot_register(...)
    adr x0, s_oem_stg1
    adr x1, stg1_entry
    mov w2, #1
    mov w3, #1
    bl #{ALIAS + BIN_FASTBOOT_REG}         // register `oem stg1`
    adr x0, s_stage
    adrp x1, #{dl_page}
    add  x1, x1, #{dl_half_lo}
    mov w2, #1
    mov w3, #0
    bl #{ALIAS + BIN_FASTBOOT_REG}         // register `stage:` -> cmd_download
{_mov64("x1", ALIAS + BIN_FETCH)}
    adr x0, s_fetch_pfx
    mov w2, #1
    mov w3, #0
    bl #{ALIAS + BIN_FASTBOOT_REG}         // register `fetch:` -> fetch_entry
    adr x0, s_max_fetch
    adr x1, s_max_fetch_val
    bl #{ALIAS + BIN_FASTBOOT_PUBLISH}     // publish max-fetch-size
    adr x0, s_pub_expdb
    adr x1, s_pub_expdb_val
    bl #{ALIAS + BIN_FASTBOOT_PUBLISH}     // publish partition-size:expdb
    {_mov64("x1", ALIAS + BIN_FBOOT)}
    adr x0, s_boot_pfx
    mov w2, #1
    mov w3, #1                             // RAM boot: Orange-State (open) devices only
    bl #{ALIAS + BIN_FASTBOOT_REG}         // register `boot` -> fbboot_entry
    ldp x29, x30, [sp], #0x10
    ret

stg1_entry:
    stp x29, x30, [sp, #-0x60]!
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    str x25, [sp, #0x40]
    mov x19, x0                            // arg
    mov x20, x1                            // download_base
    mov w21, w2                            // download_size
    cbz x19, stg1_usage
stg1_skip:
    ldrb w8, [x19]
    cmp w8, #0x20                          // skip leading spaces
    b.ne stg1_arg
    add x19, x19, #1
    b stg1_skip
stg1_arg:
    cmp w8, #0x72                          // 'r'
    b.ne stg1_usage
    ldrb w8, [x19, #1]
    cbz w8, stg1_go                        // bare `r` = stage-and-run
    cmp w8, #0x65                          // 'e' -> "remote 0x..." (EVT_REMOTE_CMD)
    b.ne stg1_usage
    mov x0, x19
    bl #{ALIAS + BIN_REMOTE}
    b stg1_ret
stg1_go:
    cbz x20, stg1_bad
    cmp w21, #0x20
    b.lo stg1_bad
    movz w9, #1, lsl #16                   // max 64 KiB
    cmp w21, w9
    b.hi stg1_bad
    ldr x9, [x20]
    {_mov64('x10', STG1_MAGIC_U64)}
    cmp x9, x10
    b.ne stg1_bad

    // dedicated 2 MiB-aligned arena so the block flip cannot touch other data
    movz x0, #0x20, lsl #16
    movz x1, #0x20, lsl #16
    bl #{ALIAS + BIN_MEMALIGN}
    cbz x0, stg1_bad
    mov x22, x0
    tst x22, #0x1fffff
    b.ne stg1_wfail

    // copy the staged code (size - 8) into the arena
    add x9, x20, #8
    sub x10, x21, #8
    mov x11, #0
stg1_cp:
    cmp x11, x10
    b.hs stg1_cp_done
    ldrb w12, [x9, x11]
    strb w12, [x22, x11]
    add x11, x11, #1
    b stg1_cp
stg1_cp_done:
    mov x12, x22
    add x13, x22, x10
stg1_dc:
    dc   civac, x12
    add  x12, x12, #0x40
    cmp  x12, x13
    b.lo stg1_dc
    dsb  sy

    // walk TTBR1 to the 2 MiB block holding the arena and flip it to RO+X
    mrs  x1, ttbr1_el1
    and  x3, x1, #0xfffffffff000
    mrs  x2, tcr_el1
    ubfx x2, x2, #16, #6
    mov  x8, #55
    sub  x8, x8, x2
    movz x6, #0xFFFF, lsl #48
stg1_wlk:
    lsr  x5, x22, x8
    and  x5, x5, #0x1FF
    add  x11, x3, x5, lsl #3
    add  x11, x11, x6
    ldr  x7, [x11]
    and  x9, x7, #3
    cmp  x9, #1
    b.eq stg1_wblk
    cmp  x9, #3
    b.ne stg1_wfail
    and  x3, x7, #0xfffffffff000
    sub  x8, x8, #9
    cmp  x8, #12
    b.hs stg1_wlk
    b    stg1_wfail
stg1_wblk:
    mov  x23, x7                           // remember original PTE
    mov  x24, x11                          // remember PTE slot
    and  x7, x7, #0xff9fffffffffffff       // clear PXN & UXN
    orr  x7, x7, #0x80                     // AP[2]: read-only (needed under WXN)
    str  x7, [x11]
    dsb  sy
    tlbi vmalle1
    dsb  sy
    ic   ialluis
    dsb  sy
    isb

    adrp x0, #{ALIAS}
    add  x0, x0, #{BIN_API_TBL}
    mov  x1, x22
    mov  w2, w21
    blr  x22
    mov  w25, w0

    // restore the PTE (writable again) before handing the arena back to the heap
    str  x23, [x24]
    dsb  sy
    tlbi vmalle1
    dsb  sy
    ic   ialluis
    dsb  sy
    isb
    mov  x0, x22
    bl #{ALIAS + BIN_FREE}
    cbnz w25, stg1_bad
    adr x0, s_ok
    bl #{ALIAS + BIN_OKAY}
    b stg1_ret
stg1_wfail:
    mov  x0, x22
    bl #{ALIAS + BIN_FREE}
stg1_bad:
    adr x0, s_bad
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
    b stg1_ret
stg1_usage:
    adr x0, s_usage
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
stg1_ret:
    ldr x25, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x60
    ret

    .balign 4
s_oem_stg1: .asciz "oem stg1"
s_stage:    .asciz "stage:"
s_fetch_pfx: .asciz "fetch:"
s_boot_pfx: .asciz "boot"
s_max_fetch: .asciz "max-fetch-size"
s_max_fetch_val: .asciz "0xfff"
s_pub_expdb: .asciz "partition-size:expdb"
s_pub_expdb_val: .asciz "{expdb_part_size:x}"
s_ok:       .asciz "LKF: stg1 ok"
s_bad:      .asciz "LKF: stg1 bad payload"
s_usage:    .asciz "LKF: stg1 r"
    .balign 4
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_STG1)
    if enc is None:
        raise RuntimeError("failed to assemble stg1 blob")
    blob = bytes(enc)
    if len(blob) > STG1_MAX:
        raise ValueError(f"stg1 blob {len(blob)} B > {STG1_MAX} B")
    return blob


def build_remote_cmd(slot_dispatch_bin: int) -> bytes:
    """Assemble the `oem stg1 remote <hex>` parser + EVT_REMOTE_CMD dispatch at
    bin@BIN_REMOTE.

    Contract (same as the Z8/Y7s slot ABI so host tooling is portable):

        oem stg1 remote 0x<1..8 hex digits>

    Strict parse (leading/trailing spaces allowed, `0x`/`0X` prefix required,
    1..8 digits so the value always fits u32, nothing else).  The parsed value is
    handed to the resident slot module as EVT_REMOTE_CMD (7); the slot answers
    through `fastboot_info` (PING -> `REMOTE:PONG_A64`, STATUS ->
    `REMOTE:STATUS_A64`, UI_STATE -> `UI:*`, `>= 0x100` -> one sanitised 64 B
    `expdb` page) and its non-zero return becomes `fastboot_okay`.  Anything
    else is fail-closed: a bad line answers `LKF: stg1 remote 0x<hex>`, and a
    declined / slot-not-loaded dispatch answers `LKF: rcmd declined`.
    """
    src = f"""
remote_entry:                          // x0 = arg ("remote 0x...")
    stp x29, x30, [sp, #-0x30]!
    stp x19, x20, [sp, #0x10]
    str x21, [sp, #0x20]
    mov x19, x0
re_skip:
    ldrb w8, [x19]
    cmp w8, #0x20
    b.ne re_lit
    add x19, x19, #1
    b re_skip
re_lit:                                // literal "remote"
    adr x9, s_remote
    mov w10, #6
re_lit_lp:
    ldrb w8, [x19], #1
    ldrb w11, [x9], #1
    cmp w8, w11
    b.ne re_bad
    subs w10, w10, #1
    b.ne re_lit_lp
    ldrb w8, [x19]
    cmp w8, #0x20
    b.ne re_bad                        // "remote" must be followed by a space
re_sp:
    ldrb w8, [x19]
    cmp w8, #0x20
    b.ne re_pfx
    add x19, x19, #1
    b re_sp
re_pfx:                                // require the 0x / 0X prefix
    cmp w8, #0x30
    b.ne re_bad
    ldrb w8, [x19, #1]
    orr w8, w8, #0x20
    cmp w8, #0x78
    b.ne re_bad
    add x19, x19, #2
    mov w20, #0                        // accumulated u32
    mov w21, #0                        // digit count
re_dig:
    ldrb w8, [x19]
    cbz w8, re_end
    cmp w8, #0x20
    b.eq re_end
    cmp w8, #0x30
    b.lo re_bad
    cmp w8, #0x39
    b.le re_dec
    orr w9, w8, #0x20
    cmp w9, #0x61
    b.lo re_bad
    cmp w9, #0x66
    b.hi re_bad
    sub w8, w9, #0x57                  // 'a'..'f' -> 10..15
    b re_acc
re_dec:
    sub w8, w8, #0x30                  // '0'..'9' -> 0..9
re_acc:
    cmp w21, #8
    b.hs re_bad                        // more than 8 digits cannot fit u32
    lsl w20, w20, #4
    orr w20, w20, w8
    add w21, w21, #1
    add x19, x19, #1
    b re_dig
re_end:
    cbz w21, re_bad                    // at least one digit is required
re_tail:
    ldrb w8, [x19], #1
    cbz w8, re_go
    cmp w8, #0x20
    b.eq re_tail                       // trailing spaces only
    b re_bad
re_go:
    mov w0, w20
    mov w3, #{EVT_REMOTE_CMD}
    bl #{ALIAS + slot_dispatch_bin}
    cbz w0, re_declined
    adr x0, s_ok
    bl #{ALIAS + BIN_OKAY}
    b re_ret
re_declined:
    adr x0, s_dec
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
    b re_ret
re_bad:
    adr x0, s_usage
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
re_ret:
    ldr x21, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

    .balign 4
s_remote: .asciz "remote"
s_ok:     .asciz "LKF: rcmd ok"
s_dec:    .asciz "LKF: rcmd declined"
s_usage:  .asciz "LKF: stg1 remote 0x<hex>"
    .balign 4
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_REMOTE)
    if enc is None:
        raise RuntimeError("failed to assemble remote_entry")
    blob = bytes(enc)
    if len(blob) > REMOTE_MAX:
        raise ValueError(f"remote_entry {len(blob)} B > {REMOTE_MAX} B")
    return blob


def build_panic_trap() -> bytes:
    """Assemble the L1 panic takeover at bin@BIN_PANIC_TRAP.

    `_panic()` ends with `bl platform_halt(HALT_ACTION_HALT, HALT_REASON_SW_PANIC)`
    (bin 0x685E8 -> 0x1D040).  MTK's platform_halt then does
    "HALT: spinning forever..." with interrupts disabled -- and since
    `mt_boot_entry()` calls `mtk_wdt_config(0)` before `boot_linux_from_storage()`,
    a panic anywhere in the Linux-boot phase spins forever with NO watchdog: the
    phone is dead until a 10 s power-key reset, with no way to learn why.

    The trap replaces that call and instead

      1. marks the next boot `MTK_WDT_NONRST2_BOOT_BOOTLOADER` (a plain TOPRGU
         register write, no locks) -- exactly what stock `fastboot_check()` looks
         for, so the next boot goes straight to fastboot (a non-zero boot mode
         passes the L0 gate untouched);
      2. resets the SoC with `platform_halt(HALT_ACTION_REBOOT, HALT_REASON_SW_RESET)`.
         Going through platform_halt (rather than a raw `wdt_swrst` write) is the
         point: its callback chain is what flushes the LK ring log into expdb
         (logstore shutdown/sync callbacks) and records the reboot reason, so the
         `panic (caller ...)` line that `_panic` already printed survives for
         `diag_expdb.py`.

    Deliberately no extra log line of its own: dprintf/`__debug_stdio_write` in a
    panic context could deadlock on a lock the panicking code still holds, and
    `_panic` has already logged the reason.  If platform_halt ever returns, the
    trap spins instead of falling back into the caller.
    """
    src = f"""
panic_trap:                            // w0 = HALT action, w1 = reason (ignored)
    stp x29, x30, [sp, #-0x20]!
    mov x29, sp
    mov w0, #{MTK_WDT_NONRST2_BOOT_BOOTLOADER}
    bl #{ALIAS + BIN_SET_NONRST2}      // next boot: fastboot_check() == true
    mov w0, #{HALT_ACTION_REBOOT}
    mov w1, #{HALT_REASON_SW_RESET}
    bl #{ALIAS + BIN_MTK_HALT}         // flushes log_store to expdb, then resets
panic_spin:
    b panic_spin
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_PANIC_TRAP)
    if enc is None:
        raise RuntimeError("failed to assemble panic_trap")
    blob = bytes(enc)
    if len(blob) > PANIC_TRAP_MAX:
        raise ValueError(f"panic_trap {len(blob)} B > {PANIC_TRAP_MAX} B")
    return blob


def build_menu_hooks(slot_dispatch_bin: int) -> bytes:
    """Assemble the boot-menu logo/tick hooks at bin@BIN_MENU.

    xaga's stock `boot_menu_select` (bin 0xB300) paints a text menu and then spins
    polling two keys.  Every ``bl update_menu`` plus the ``detect_key`` poll are
    re-pointed here (4 sites):

      * `bl update_menu(0)`   (0xB3CC) -> menu_logo_entry   [EVT_FASTBOOT_LOGO = 2]
      * `bl detect_key(k)`    (0xB3E4) -> menu_key_entry    [EVT_FASTBOOT_TICK = 3,
                                                           arg = 0x100 | key]
      * `bl update_menu(sel)` (0xB4C4/0xB4E0) -> menu_tick_entry [EVT_FASTBOOT_TICK = 3,
                                                                 arg = menu index]
      * `bl update_menu(0)`   (0xB544, selection wrap-around) -> menu_tick_entry
                                                                    [EVT 3, arg = 0]

    For the two update_menu sites a non-zero slot return means "the slot owns the
    screen": the stock text menu is skipped.  A zero return replays stock exactly.
    The key poll is always replayed so stock behaviour is untouched when the slot is
    disabled (loaded != 1) -- slot_dispatch is fail-closed by itself.

    The poll site passes arg = 0x100 | key index because the plain menu index it
    would otherwise carry collides with the key index (3) once a device exposes a
    fourth menu entry; slots read `arg < 0x100` as "selection changed".
    """
    src = f"""
menu_logo_entry:                       // w0 = menu index
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov w19, w0
    mov w0, w19
    mov w3, #2                         // EVT_FASTBOOT_LOGO
    bl  #{ALIAS + slot_dispatch_bin}
    cbnz w0, menu_claimed
    mov w0, w19
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    b   #{ALIAS + BIN_UPDATE_MENU}
menu_claimed:
    mov w0, w19
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret

menu_tick_entry:                       // w0 = menu index
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov w19, w0
    mov w0, w19
    mov w3, #3                         // EVT_FASTBOOT_TICK
    bl  #{ALIAS + slot_dispatch_bin}
    cbnz w0, menu_claimed
    mov w0, w19
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    b   #{ALIAS + BIN_UPDATE_MENU}

menu_key_entry:                        // w0 = key index being polled
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    mov w19, w0
    orr w0, w19, #0x100                // arg = 0x100 | key (poll tick)
    mov w3, #3                         // EVT_FASTBOOT_TICK
    bl  #{ALIAS + slot_dispatch_bin}
    mov w0, w19
    bl  #{ALIAS + BIN_DETECT_KEY}      // replay stock key poll
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_MENU)
    if enc is None:
        raise RuntimeError("failed to assemble menu hooks")
    blob = bytes(enc)
    if len(blob) > MENU_MAX:
        raise ValueError(f"menu hooks {len(blob)} B > {MENU_MAX} B")
    # entry offsets are baked into the patch table; make sure a code edit cannot
    # silently shift them (each entry starts with `stp x29, x30, [sp, #-0x20]!`)
    prologue = struct.pack("<I", 0xA9BE7BFD)
    for off in (MENU_LOGO_OFF, MENU_TICK_OFF, MENU_KEY_OFF):
        if blob[off:off + 4] != prologue:
            raise ValueError(f"menu hooks entry at +0x{off:X} is not a function prologue")
    return blob


def build_banner_hook(slot_dispatch_bin: int, hook_bin: int) -> bytes:
    """Assemble the post-warning screen EVT_BOOT_BANNER hook.

    xaga's boot-state warning (Orange State, bin 0x516C0) clears the screen, prints
    its text and then kicks the watchdog right before sleeping 5 s.  Hooking that
    kick lets a slot repaint its brand overlay ON the warning screen instead of
    being wiped by it.  The hook replays the kick first, then dispatches
    EVT_BOOT_BANNER (4) with arg 0, and returns the kick's return value.
    """
    src = f"""
banner_hook:
    stp x29, x30, [sp, #-0x20]!
    str x19, [sp, #0x10]
    bl  #{ALIAS + BIN_WDT_KICK}
    mov w19, w0                           // keep the kick's return value
    mov w0, #0                            // arg = 0
    mov w3, #4                            // EVT_BOOT_BANNER
    bl  #{ALIAS + slot_dispatch_bin}
    mov w0, w19
    ldr x19, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret
"""
    enc, _ = _KS.asm(src, addr=ALIAS + hook_bin)
    if enc is None:
        raise RuntimeError("failed to assemble banner_hook")
    return bytes(enc)


def build_orange_delay_hook(work_slot: str = DEFAULT_WORK_SLOT) -> bytes:
    """Assemble the L2 Orange-State warning delay hook at bin@BIN_ORANGE_DELAY.

    The boot-state warning (bin 0x516C0) clears the screen, prints its text,
    kicks the watchdog and then sleeps 5 s (`bl spin(5000000)`).  That 5 s is the
    slowest single step of every cold boot on an open (Orange-State) device, and
    on a forge'd device the slot module already repaints its own badge over that
    screen (EVT_BOOT_BANNER), so the wait buys nothing.

    The hook replaces the `bl spin` call and picks the delay from POLICY:

      * POLICY unreadable / invalid (-1) or without FLAG_SLOT_EXEC (bit0) ->
        replay the stock delay we were handed (5 s): a device that is not running
        a slot module keeps stock behaviour exactly;
      * POLICY valid with FLAG_SLOT_EXEC -> ORANGE_SHORT_US (0.3 s), so the
        warning text still flashes while the boot no longer waits 5 s.

    Fail-closed direction: any doubt about POLICY means "keep the long delay".
    """
    work_slot = normalize_slot(work_slot)
    src = f"""
orange_delay_hook:                     // w0 = stock delay (usecs) from the caller
    stp x29, x30, [sp, #-0x20]!
    stp x19, x20, [sp, #0x10]
    mov w19, w0                        // remember the stock 5 s
    adr x0, s_slot
    bl #{ALIAS + BIN_GUARD_POL}        // x0 = POLICY flags or -1
    cmn x0, #1
    b.eq od_stock
    tst w0, #1                         // FLAG_SLOT_EXEC
    b.eq od_stock
    movz w0, #{ORANGE_SHORT_US & 0xFFFF}     // mov cannot encode 300000
    movk w0, #{(ORANGE_SHORT_US >> 16) & 0xFFFF}, lsl #16
    b od_go
od_stock:
    mov w0, w19
od_go:
    bl #{ALIAS + BIN_SPIN}
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x20
    ret

    .balign 4
s_slot: .asciz "{work_slot}"
    .balign 4
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_ORANGE_DELAY)
    if enc is None:
        raise RuntimeError("failed to assemble orange_delay_hook")
    blob = bytes(enc)
    if len(blob) > ORANGE_DELAY_MAX:
        raise ValueError(f"orange_delay_hook {len(blob)} B > {ORANGE_DELAY_MAX} B")
    return blob


def build_fbboot_hook(slot_dispatch_bin: int, hook_bin: int) -> bytes:
    """Assemble the `boot` (RAM fastboot boot) forwarding stub at bin@BIN_FBOOT.

    `fastboot boot <img>` (platform-tools) uploads the image with the normal
    `download:` transfer and then sends a `boot...` command; LK hands every
    command handler (x0 = arg, x1 = download_base, w2 = download_size) per
    fastboot.c.  Zero policy lives here: the stub only

      1. refuses unless the slot loader committed (UI_STATE loaded == 1 and the
         XGSTATE1 magic is present) -- fail-closed on stale DRAM,
      2. hands {download_base, download_size} to the resident slot module as
         EVT_FASTBOOT_BOOT (5),
      3. on w0 == 1 tail-calls the stock `cmd_continue` (fastboot_okay +
         fastboot_exit + notify_boot_linux), so the ordinary boot flow runs and
         `load_vfy_boot` finds the staged image through
         AvbOps->get_preloaded_partition that the slot installed,
      4. on w0 == 0 answers fastboot_fail("LKF: boot bad image") -- nothing is
         written to flash on either path.
    """
    src = f"""
fbboot_entry:                          // x0 = arg, x1 = dl_base, w2 = dl_size
    stp x29, x30, [sp, #-0x30]!
    stp x19, x20, [sp, #0x10]
    uxtw x2, w2                        // dl_size is a C `unsigned int`: clear the
                                       // undefined upper half before pairing it
    stp x1, x2, [sp, #0x20]            // hand the pair to the slot on our own stack
    adrp x19, #{VA_UI_STATE & ~0xFFF}
    add  x19, x19, #{VA_UI_STATE & 0xFFF}
    ldr  w8, [x19, #0x00]              // loaded must be 1 (slot ready)
    cmp  w8, #1
    b.ne fbb_fail
    {_mov64("x9", UI_STATE_MAGIC)}
    ldr  x10, [x19, #{UI_MAGIC_OFF}]
    cmp  x10, x9
    b.ne fbb_fail
    ldr  x0, [x19, #0x20]              // slot_base
    ldr  w1, [x19, #0x30]              // slot_len
    ldr  x9, [x19, #0x28]              // slot_entry
    adrp x2, #{ALIAS}
    add  x2, x2, #{BIN_API_TBL}
    mov  w3, #{EVT_FASTBOOT_BOOT}
    add  x4, sp, #0x20                 // x4 = &(dl_base, dl_size)
    blr  x9
    cbz  w0, fbb_fail
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    b    #{ALIAS + BIN_CMD_CONTINUE}   // honest stock boot flow, zero flash writes
fbb_fail:
    adr x0, s_fbb_bad
    bl  #{ALIAS + BIN_FASTBOOT_FAIL}
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

    .balign 4
s_fbb_bad: .asciz "LKF: boot bad image"
    .balign 4
"""
    enc, _ = _KS.asm(src, addr=ALIAS + hook_bin)
    if enc is None:
        raise RuntimeError("failed to assemble fbboot_entry")
    blob = bytes(enc)
    if len(blob) > FBOOT_MAX:
        raise ValueError(f"fbboot stub {len(blob)} B > {FBOOT_MAX} B")
    return blob


def build_fbgate(work_slot: str = DEFAULT_WORK_SLOT) -> bytes:
    """Assemble the L0 forced-fastboot gate at bin@BIN_FBGATE.

    Hooked in place of `bl get_boot_mode` inside `mt_boot_init` (bin 0xC9D8), so
    the caller's `and w0,#0xff; cmp w0,#0x63; b.eq notify_enter_fastboot` decides
    with what we return.  Decision chain (fail-closed into fastboot):

      a) boot_mode == 0x63 (FASTBOOT_BOOT)  -> unchanged;
      b) any other non-zero boot_mode       -> unchanged.  META(1) / RECOVERY(2)
         / FACTORY(4) / ALARM(7) / KPOC(8) and every `boot_menu_select()` choice
         are stock entry points (key combos, pl_mode, boot menu) and are never
         overridden;
      c) boot_mode == NORMAL_BOOT(0):
         1. hardware crash catch -- platform_get_boot_reason() in
            {3 BR_WDT, 9 BR_WDT_SW, 10 BR_WDT_HW, 33 BR_REBOOT_EXCEPTION} ->
            fastboot; reason 4 (BR_WDT_BY_PASS_PWK) counts only when
            mboot_params_get_exp_type() or mboot_params_get_wdt_status() is
            non-zero (a plain software reboot leaves both 0);
         2. POLICY @ work_slot:0x7F0000 (32 B, magic "PLCY" + version 1 + IEEE
            CRC32 over bytes[0:0x1C]); unreadable/invalid -> fastboot;
              * Channel A: boot_ticket (u32 @+0x10) > 0 -> decrement, recompute
                the CRC32, write the page back; a short write means the ticket
                could not be torn -> fastboot, otherwise boot;
              * Channel B: FLAG_AUTO_BOOT (bit1 of flags @+0x08) -> boot.  xaga
                has no Z8-style BCAB misc metadata, so AUTO_BOOT is permanent
                (no tries counter); leave it clear and hand out tickets when a
                crash loop must be caught;
         3. default -> fastboot.

    On the fastboot path the forced mode is also stored into g_boot_mode so
    later readers of get_boot_mode() agree with what we booted.
    """
    work_slot = normalize_slot(work_slot)
    src = f"""
    stp x29, x30, [sp, #-0x80]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]

    bl  #{ALIAS + BIN_GET_BOOT_MODE}
    and w21, w0, #0xFF
    cmp w21, #0x63
    b.eq gate_ret
    cbnz w21, gate_ret                 // META/RECOVERY/FACTORY/ALARM/KPOC and
                                       // boot-menu picks: stock decision stands

    // ---- 1) hardware crash catch ----
    bl  #{ALIAS + BIN_BOOT_REASON}
    cmp w0, #3
    b.eq gate_fb
    cmp w0, #9
    b.eq gate_fb
    cmp w0, #10
    b.eq gate_fb
    cmp w0, #33
    b.eq gate_fb
    cmp w0, #4
    b.ne gate_policy
    str wzr, [sp, #0x40]
    add x0, sp, #0x40
    bl  #{ALIAS + BIN_MBOOT_EXP_TYPE}
    cbz w0, gate_policy
    ldr w8, [sp, #0x40]
    cbnz w8, gate_fb
    str wzr, [sp, #0x40]
    add x0, sp, #0x40
    bl  #{ALIAS + BIN_MBOOT_WDT_STATUS}
    cbz w0, gate_policy
    ldr w8, [sp, #0x40]
    cbnz w8, gate_fb

    // ---- 2) POLICY @ work_slot:0x7F0000 ----
gate_policy:
    adr x0, s_slot
    bl  #{ALIAS + BIN_BIO_OPEN_LABEL}
    cbz x0, gate_fb
    mov x19, x0

    mov x0, x19
    add x1, sp, #0x40
    movz w2, #0x7F, lsl #16
    mov w3, #32
    bl  #{ALIAS + BIN_BIO_READ}
    cmp w0, #32
    b.ne gate_close_fb

    ldr w8, [sp, #0x40]                // magic "PLCY"
    movz w9, #0x4C50
    movk w9, #0x5943, lsl #16
    cmp w8, w9
    b.ne gate_close_fb
    ldr w8, [sp, #0x44]                // version == 1
    cmp w8, #1
    b.ne gate_close_fb
    mov w0, #0
    add x1, sp, #0x40
    mov w2, #0x1C
    bl  #{ALIAS + BIN_CRC32}
    ldr w9, [sp, #0x5C]
    cmp w0, w9
    b.ne gate_close_fb

    // Channel A: one-shot boot ticket
    ldr w20, [sp, #0x50]
    cbz w20, gate_check_auto
    sub w20, w20, #1
    str w20, [sp, #0x50]
    mov w0, #0
    add x1, sp, #0x40
    mov w2, #0x1C
    bl  #{ALIAS + BIN_CRC32}
    str w0, [sp, #0x5C]
    mov x0, x19
    add x1, sp, #0x40
    movz w2, #0x7F, lsl #16
    mov w3, #32
    bl  #{ALIAS + BIN_BIO_WRITE}
    mov w22, w0
    mov x0, x19
    bl  #{ALIAS + BIN_BIO_CLOSE}
    cmp w22, #32
    b.ne gate_fb                       // ticket could not be torn -> fastboot
    b   gate_ret                       // boot this once

    // Channel B: FLAG_AUTO_BOOT (bit1) -> boot
gate_check_auto:
    ldr w20, [sp, #0x48]
    mov x0, x19
    bl  #{ALIAS + BIN_BIO_CLOSE}
    tst w20, #2
    b.eq gate_fb

gate_ret:
    mov w0, w21
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x80
    ret

gate_close_fb:
    mov x0, x19
    bl  #{ALIAS + BIN_BIO_CLOSE}
gate_fb:
    mov w21, #0x63
    {_mov64("x9", ALIAS + BIN_G_BOOT_MODE)}
    mov w8, #0x63
    strb w8, [x9]
    b   gate_ret

    .balign 4
s_slot: .asciz "{work_slot}"
    .balign 4
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_FBGATE)
    if enc is None:
        raise RuntimeError("failed to assemble fbgate")
    blob = bytes(enc)
    if len(blob) > FBGATE_MAX:
        raise ValueError(f"fbgate {len(blob)} B > {FBGATE_MAX} B")
    return blob


def build_fetch() -> bytes:
    """Assemble the `fetch:` partition readback handler at bin@BIN_FETCH.

    Protocol (matches platform-tools 36 `fastboot fetch PARTITION OUT_FILE`):
      host  -> `getvar:max-fetch-size`  (published as 0x4000 by stg1_register)
      host  -> `getvar:partition-size:<part>`  (stock xaga LK already answers)
      host  -> `fetch:<part>:0x<off>:0x<len>`
      device-> `DATA%08x` header, then <len> raw bytes, then `OKAY`

    Argument parsing is strict and fail-closed (same rules as
    core/fetch_patches.py): partition name limited to [A-Za-z0-9_.-] (<= 31 B),
    offset and length MUST carry the lowercase `0x` prefix with 1..16 hex
    digits, length in 1..FETCH_CHUNK, nothing but spaces may trail.  A bad
    argument never starts a transfer, so the host/device byte count cannot
    drift and wedge the USB endpoint.
    """
    src = f"""
fetch_entry:                            // x0 = arg, x1/w2 unused
    stp x29, x30, [sp, #-0x80]!
    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    mov x19, x0
    add x20, sp, #0x60                  // partition name (32 B)

fe_skip:
    ldrb w8, [x19]
    cmp w8, #0x20                        // skip leading spaces
    b.ne fe_name
    add x19, x19, #1
    b fe_skip

fe_name:
    mov w9, #0
fe_nm:
    ldrb w8, [x19]
    cmp w8, #0x3a                        // ':'
    b.eq fe_nm_done
    cbz w8, fe_bad
    cmp w9, #31
    b.hs fe_bad
    sub w10, w8, #0x30                   // 0-9
    cmp w10, #9
    b.ls fe_nm_ok
    sub w10, w8, #0x41                   // A-Z
    cmp w10, #25
    b.ls fe_nm_ok
    sub w10, w8, #0x61                   // a-z
    cmp w10, #25
    b.ls fe_nm_ok
    cmp w8, #0x2e                        // '.'
    b.eq fe_nm_ok
    cmp w8, #0x5f                        // '_'
    b.eq fe_nm_ok
    cmp w8, #0x2d                        // '-'
    b.ne fe_bad
fe_nm_ok:
    strb w8, [x20, w9, uxtw]
    add w9, w9, #1
    add x19, x19, #1
    b fe_nm
fe_nm_done:
    cbz w9, fe_bad
    strb wzr, [x20, w9, uxtw]
    add x19, x19, #1

    mov x0, x19                          // offset
    bl hex_strict
    cbz x1, fe_bad
    mov x21, x0
    mov x19, x1
    ldrb w8, [x19]
    cmp w8, #0x3a
    b.ne fe_bad
    add x19, x19, #1

    mov x0, x19                          // length
    bl hex_strict
    cbz x1, fe_bad
    mov x22, x0
    mov x19, x1

fe_tail:
    ldrb w8, [x19]
    cbz w8, fe_len
    cmp w8, #0x20
    b.ne fe_bad
    add x19, x19, #1
    b fe_tail

fe_len:
    cbz x22, fe_bad
    movz x9, #{FETCH_CHUNK}
    cmp x22, x9
    b.hi fe_bad

    mov x0, x20
    bl #{ALIAS + BIN_BIO_OPEN_LABEL}
    cbz x0, fe_nopart
    mov x23, x0
    mov x0, #0x40
    add x1, x22, #16
    bl #{ALIAS + BIN_MEMALIGN}
    cbz x0, fe_close_fail
    mov x24, x0
    mov x0, x23
    mov x1, x24
    mov x2, x21
    mov x3, x22
    bl #{ALIAS + BIN_BIO_READ}
    mov x25, x0
    mov x0, x23
    bl #{ALIAS + BIN_BIO_CLOSE}
    cmp x25, x22
    b.ne fe_free_fail

    // ---- build "DATA%08x" (12 bytes, no NUL) ----
    add x26, sp, #0x50
    movz w8, #0x4144                     // 'D','A'
    movk w8, #0x4154, lsl #16            // 'T','A'
    str w8, [x26]
    mov w9, w22
    mov w10, #28
    mov w12, #0
fe_hdr:
    lsr w11, w9, w10
    and w11, w11, #0xf
    add w11, w11, #0x30
    cmp w11, #0x39
    b.ls fe_hdr_dig
    add w11, w11, #0x27                  // 'a' - '0' - 10 -> lowercase hex
fe_hdr_dig:
    add x14, x26, #4                     // skip the "DATA" prefix
    add x13, x14, w12, uxtw
    strb w11, [x13]
    add w12, w12, #1
    sub w10, w10, #4
    cmp w12, #8
    b.lo fe_hdr

    mov x0, x26
    mov w1, #12
    bl #{ALIAS + BIN_RESP_SEND}          // DATA%08x header (IN endpoint)

    // A payload whose length is a multiple of 512 ends its bulk transfer with a
    // zero-length packet (ZLP); the host would read that ZLP as the response and
    // fail with "Device sent unknown status code".  In that case append OKAY to
    // the payload transfer so the ZLP never happens (the trailing OKAY becomes
    // the short packet the host reads as the final response).
    and w9, w22, #0x1ff
    cbz w9, fe_ok_inline
    mov x0, x24
    mov w1, w22
    bl #{ALIAS + BIN_RESP_SEND}          // payload (<= 0xfffc, short-packet tail)
    mov x0, x24
    bl #{ALIAS + BIN_FREE}
    adr x0, s_fetch_ok
    bl #{ALIAS + BIN_OKAY}
    b fe_ret

fe_ok_inline:
    add x0, x24, w22, uxtw               // buf + len
    movz w10, #0x4b4f                    // 'O','K'
    movk w10, #0x5941, lsl #16           // 'A','Y'
    str w10, [x0]
    mov x0, x24
    add w1, w22, #4
    bl #{ALIAS + BIN_RESP_SEND}          // payload || "OKAY"
{_mov64("x9", ALIAS + 0xF2000)}
    mov w10, #2
    str w10, [x9, #0xb8]                 // mark response sent (fastboot state)
    mov x0, x24
    bl #{ALIAS + BIN_FREE}
    b fe_ret

fe_bad:
    adr x0, s_fetch_bad
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
    b fe_ret
fe_nopart:
    adr x0, s_fetch_nopart
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
    b fe_ret
fe_free_fail:
    mov x0, x24
    bl #{ALIAS + BIN_FREE}
    adr x0, s_fetch_io
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
    b fe_ret
fe_close_fail:
    mov x0, x23
    bl #{ALIAS + BIN_BIO_CLOSE}
    adr x0, s_fetch_oom
    bl #{ALIAS + BIN_FASTBOOT_FAIL}
fe_ret:
    ldp x25, x26, [sp, #0x40]
    ldp x23, x24, [sp, #0x30]
    ldp x21, x22, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x80
    ret

// ---------------------------------------------------------------------------
// hex_strict(x0 = cursor) -> x0 = value, x1 = cursor after the digits
//                           (x1 = 0 on any parse error)
// Requires lowercase `0x` then 1..16 hex digits; fail-closed otherwise.
// clobbers x2..x10.
// ---------------------------------------------------------------------------
hex_strict:
    ldrb w8, [x0]
    cmp w8, #0x30                        // '0'
    b.ne hs_bad
    ldrb w8, [x0, #1]
    cmp w8, #0x78                        // 'x'
    b.ne hs_bad
    add x2, x0, #2
    mov x3, #0
    mov w4, #0
hs_loop:
    ldrb w8, [x2]
    sub w9, w8, #0x30
    cmp w9, #9
    b.ls hs_acc
    orr w5, w8, #0x20
    sub w9, w5, #0x61
    cmp w9, #5
    b.hi hs_end
    add w9, w9, #10
hs_acc:
    lsl x3, x3, #4
    orr x3, x3, x9
    add w4, w4, #1
    cmp w4, #16
    b.hs hs_bad
    add x2, x2, #1
    b hs_loop
hs_end:
    cbz w4, hs_bad
    mov x0, x3
    mov x1, x2
    ret
hs_bad:
    mov x1, #0
    ret

    .balign 4
s_fetch_ok:     .asciz "LKF: fetch ok"
s_fetch_bad:    .asciz "LKF: fetch bad arg"
s_fetch_nopart: .asciz "LKF: fetch no part"
s_fetch_io:     .asciz "LKF: fetch io"
s_fetch_oom:    .asciz "LKF: fetch oom"
    .balign 4
"""
    enc, _ = _KS.asm(src, addr=ALIAS + BIN_FETCH)
    if enc is None:
        raise RuntimeError("failed to assemble fetch handler")
    blob = bytes(enc)
    if len(blob) > FETCH_MAX:
        raise ValueError(f"fetch handler {len(blob)} B > {FETCH_MAX} B")
    return blob


def emit_all_xaga_patches(
    work_slot: str = DEFAULT_WORK_SLOT,
    *,
    fallback_slot: str = DEFAULT_FALLBACK_SLOT,
    enable_write_guard: bool = True,
) -> dict[str, dict]:
    """Emit every Stage B1 xaga mirror patch (body_off / expect / write hex)."""
    work_slot = normalize_slot(work_slot)
    fallback_slot = normalize_slot(fallback_slot)
    cap_flags = CAP_WRITE_GUARD if enable_write_guard else 0

    api_blob = build_api_table(cap_flags=cap_flags)
    loader = build_loader(work_slot=work_slot)
    dputc_code, banner_off = build_dputc_dispatch()
    slot_dispatch_bin = BIN_DPUTC + banner_off + 4   # right after `mov w3, #4`
    rbticket = build_reboot_ticket_dispatch(slot_dispatch_bin)

    out: dict[str, dict] = {
        "l1_api_table_0x490": {
            "body_off": BIN_API_TBL,
            "expect": bytes(len(api_blob)).hex(),
            "write": api_blob.hex(),
        },
        "boot_slot_loader_0x560": {
            "body_off": BIN_LOADER,
            "expect": bytes(len(loader)).hex(),
            "write": loader.hex(),
        },
        "early_boot_hook": {
            "body_off": BIN_VINIT_CALL,
            "expect": _enc_bl(BIN_VINIT_CALL, BIN_VINIT_ORIG).hex(),
            "write": _enc_bl(BIN_VINIT_CALL, BIN_LOADER).hex(),
        },
        "dputc_dispatch_0x8691C": {
            "body_off": BIN_DPUTC,
            "expect": bytes(len(dputc_code)).hex(),
            "write": dputc_code.hex(),
        },
        "dputc_hook": {
            "body_off": BIN_DPUTC_CALL,
            "expect": _enc_bl(BIN_DPUTC_CALL, BIN_DPUTC_ORIG).hex(),
            "write": _enc_bl(BIN_DPUTC_CALL, BIN_DPUTC).hex(),
        },
        "reboot_ticket_dispatch_0x869C4": {
            "body_off": BIN_RBTICKET,
            "expect": bytes(len(rbticket)).hex(),
            "write": rbticket.hex(),
        },
        "reboot_ticket_hook": {
            "body_off": BIN_RBTICKET_CALL,
            "expect": _enc_bl(BIN_RBTICKET_CALL, BIN_RBTICKET_ORIG).hex(),
            "write": _enc_bl(BIN_RBTICKET_CALL, BIN_RBTICKET).hex(),
        },
    }
    stg1_blob = build_stg1()
    out["stg1_oem_0x187C"] = {
        "body_off": BIN_STG1,
        "expect": bytes(len(stg1_blob)).hex(),
        "write": stg1_blob.hex(),
    }
    fetch_blob = build_fetch()
    out["fetch_handler_0x1D00"] = {
        "body_off": BIN_FETCH,
        "expect": bytes(len(fetch_blob)).hex(),
        "write": fetch_blob.hex(),
    }
    out["stg1_reg_hook"] = {
        "body_off": BIN_REG_CALL,
        "expect": _enc_bl(BIN_REG_CALL, BIN_FASTBOOT_REG).hex(),
        "write": _enc_bl(BIN_REG_CALL, BIN_STG1).hex(),
    }
    menu_blob = build_menu_hooks(slot_dispatch_bin)
    out["menu_hooks_0x1C00"] = {
        "body_off": BIN_MENU,
        "expect": bytes(len(menu_blob)).hex(),
        "write": menu_blob.hex(),
    }
    fbboot_blob = build_fbboot_hook(slot_dispatch_bin, BIN_FBOOT)
    rbticket2 = build_reboot_ticket_dispatch2(slot_dispatch_bin)
    out["reboot_ticket2_0x86D00"] = {
        "body_off": BIN_RBTICKET2,
        "expect": bytes(len(rbticket2)).hex(),
        "write": rbticket2.hex(),
    }
    out["reboot_ticket2_hook"] = {
        "body_off": BIN_RBTICKET2_CALL,
        "expect": _enc_bl(BIN_RBTICKET2_CALL, BIN_RBTICKET2_ORIG).hex(),
        "write": _enc_bl(BIN_RBTICKET2_CALL, BIN_RBTICKET2).hex(),
    }
    orange_blob = build_orange_delay_hook(work_slot=work_slot)
    out["orange_delay_0x86C00"] = {
        "body_off": BIN_ORANGE_DELAY,
        "expect": bytes(len(orange_blob)).hex(),
        "write": orange_blob.hex(),
    }
    out["orange_delay_patch"] = {
        "body_off": BIN_ORANGE_DELAY_CALL,
        "expect": _enc_bl(BIN_ORANGE_DELAY_CALL, BIN_SPIN).hex(),
        "write": _enc_bl(BIN_ORANGE_DELAY_CALL, BIN_ORANGE_DELAY).hex(),
    }
    out["orange_delay_patch2"] = {
        "body_off": BIN_ORANGE_DELAY_CALL2,
        "expect": _enc_bl(BIN_ORANGE_DELAY_CALL2, BIN_SPIN).hex(),
        "write": _enc_bl(BIN_ORANGE_DELAY_CALL2, BIN_ORANGE_DELAY).hex(),
    }
    panic_blob = build_panic_trap()
    out["panic_trap_0xC00"] = {
        "body_off": BIN_PANIC_TRAP,
        "expect": bytes(len(panic_blob)).hex(),
        "write": panic_blob.hex(),
    }
    out["panic_trap_hook"] = {
        "body_off": BIN_PANIC_HALT_CALL,
        "expect": _enc_bl(BIN_PANIC_HALT_CALL, BIN_PANIC_HALT_ORIG).hex(),
        "write": _enc_bl(BIN_PANIC_HALT_CALL, BIN_PANIC_TRAP).hex(),
    }
    remote_blob = build_remote_cmd(slot_dispatch_bin)
    out["remote_cmd_0xA00"] = {
        "body_off": BIN_REMOTE,
        "expect": bytes(len(remote_blob)).hex(),
        "write": remote_blob.hex(),
    }
    fbgate_blob = build_fbgate(work_slot=work_slot)
    out["fbgate_0x800"] = {
        "body_off": BIN_FBGATE,
        "expect": bytes(len(fbgate_blob)).hex(),
        "write": fbgate_blob.hex(),
    }
    out["fbgate_hook"] = {
        "body_off": BIN_GET_BOOT_MODE_CALL,
        "expect": _enc_bl(BIN_GET_BOOT_MODE_CALL, BIN_GET_BOOT_MODE).hex(),
        "write": _enc_bl(BIN_GET_BOOT_MODE_CALL, BIN_FBGATE).hex(),
    }
    out["fbboot_hook_0x2100"] = {
        "body_off": BIN_FBOOT,
        "expect": bytes(len(fbboot_blob)).hex(),
        "write": fbboot_blob.hex(),
    }
    out["menu_logo_hook"] = {
        "body_off": BIN_MENU_LOGO_CALL,
        "expect": _enc_bl(BIN_MENU_LOGO_CALL, BIN_UPDATE_MENU).hex(),
        "write": _enc_bl(BIN_MENU_LOGO_CALL, BIN_MENU).hex(),
    }
    out["menu_tick1_hook"] = {
        "body_off": BIN_MENU_UPD1_CALL,
        "expect": _enc_bl(BIN_MENU_UPD1_CALL, BIN_UPDATE_MENU).hex(),
        "write": _enc_bl(BIN_MENU_UPD1_CALL, BIN_MENU + MENU_TICK_OFF).hex(),
    }
    out["menu_tick2_hook"] = {
        "body_off": BIN_MENU_UPD2_CALL,
        "expect": _enc_bl(BIN_MENU_UPD2_CALL, BIN_UPDATE_MENU).hex(),
        "write": _enc_bl(BIN_MENU_UPD2_CALL, BIN_MENU + MENU_TICK_OFF).hex(),
    }
    out["menu_tick3_hook"] = {
        "body_off": BIN_MENU_UPD3_CALL,
        "expect": _enc_bl(BIN_MENU_UPD3_CALL, BIN_UPDATE_MENU).hex(),
        "write": _enc_bl(BIN_MENU_UPD3_CALL, BIN_MENU + MENU_TICK_OFF).hex(),
    }
    out["menu_key_hook"] = {
        "body_off": BIN_MENU_KEY_CALL,
        "expect": _enc_bl(BIN_MENU_KEY_CALL, BIN_DETECT_KEY).hex(),
        "write": _enc_bl(BIN_MENU_KEY_CALL, BIN_MENU + MENU_KEY_OFF).hex(),
    }
    banner_hook_off = BIN_DPUTC + len(dputc_code)
    banner_hook = build_banner_hook(slot_dispatch_bin, banner_hook_off)
    if banner_hook_off + len(banner_hook) > BIN_RBTICKET:
        raise ValueError(
            f"banner_hook {len(banner_hook)} B does not fit after dputc+banner "
            f"({len(dputc_code)} B) in the {DPUTC_MAX} B cave"
        )
    out["banner_hook"] = {
        "body_off": banner_hook_off,
        "expect": bytes(len(banner_hook)).hex(),
        "write": banner_hook.hex(),
    }
    out["orange_warn_hook"] = {
        "body_off": BIN_ORANGE_WDT_CALL,
        "expect": _enc_bl(BIN_ORANGE_WDT_CALL, BIN_WDT_KICK).hex(),
        "write": _enc_bl(BIN_ORANGE_WDT_CALL, banner_hook_off).hex(),
    }
    if enable_write_guard:
        pol_blob, guard_blob = build_guard(work_slot=work_slot, fallback_slot=fallback_slot)
        out["guard_policy_read_0x338"] = {
            "body_off": BIN_GUARD_POL,
            "expect": bytes(len(pol_blob)).hex(),
            "write": pol_blob.hex(),
            "feature": "write_guard",
        }
        out["guard_body_0x3C0"] = {
            "body_off": BIN_GUARD_BODY,
            "expect": bytes(len(guard_blob)).hex(),
            "write": guard_blob.hex(),
            "feature": "write_guard",
        }
        guard_log = build_guard_log()
        out["guard_log_0xF00"] = {
            "body_off": BIN_GUARD_LOG,
            "expect": bytes(len(guard_log)).hex(),
            "write": guard_log.hex(),
            "feature": "write_guard",
        }
        out["guard_flash_hook"] = {
            "body_off": BIN_GUARD_FLASH_CALL,
            "expect": _enc_bl(BIN_GUARD_FLASH_CALL, BIN_GUARD_ORIG_FN).hex(),
            "write": _enc_bl(BIN_GUARD_FLASH_CALL, BIN_GUARD_BODY).hex(),
            "feature": "write_guard",
        }
        out["guard_erase_hook"] = {
            "body_off": BIN_GUARD_ERASE_CALL,
            "expect": _enc_bl(BIN_GUARD_ERASE_CALL, BIN_GUARD_ORIG_FN).hex(),
            "write": _enc_bl(BIN_GUARD_ERASE_CALL, BIN_GUARD_BODY).hex(),
            "feature": "write_guard",
        }
    return out


PATCH_BLOCK_BEGIN = "# >>> mirror_xaga patches (generated by core/mirror_xaga.py -- do not edit by hand) >>>"
PATCH_BLOCK_END = "# <<< mirror_xaga patches <<<"


def render_patch_block(payload_bin: int) -> str:
    """Render every generated patch as profile TOML text (`file = payload_bin + body_off`)."""
    lines: list[str] = [PATCH_BLOCK_BEGIN]
    for name, spec in emit_all_xaga_patches().items():
        off = int(spec["body_off"])
        lines.append("[[patch]]")
        lines.append(f'name         = "{name}"')
        lines.append('container    = "lk"')
        lines.append(f"body_off     = 0x{off:X}")
        lines.append(f"file         = 0x{payload_bin + off:X}")
        lines.append(f'expect_bytes = "{spec["expect"]}"')
        lines.append(f'write_bytes  = "{spec["write"]}"')
        if spec.get("feature"):
            lines.append(f'feature      = "{spec["feature"]}"')
        lines.append("")
    lines.append(PATCH_BLOCK_END)
    return "\n".join(lines)


def sync_profile_toml(profile_path) -> int:
    """Rewrite the generated patch block inside a firmware profile TOML file.

    Returns the number of patches written.  Existing hand-written content outside the
    marker block is preserved byte for byte.
    """
    from pathlib import Path

    p = Path(profile_path)
    text = p.read_text(encoding="utf-8")
    payload_bin = 0
    for line in text.splitlines():
        m = line.strip().replace(" ", "")
        if m.startswith("payload={bin="):
            payload_bin = int(m.split("bin=0x")[1].split(",")[0], 16)
            break
    if not payload_bin:
        raise ValueError(f"{p}: [image].payload.bin not found; cannot place patches")

    block = render_patch_block(payload_bin)
    if PATCH_BLOCK_BEGIN in text:
        pre, rest = text.split(PATCH_BLOCK_BEGIN, 1)
        _old, post = rest.split(PATCH_BLOCK_END, 1)
        text = pre + block + post
    else:
        text = text.rstrip("\n") + "\n\n" + block + "\n"
    p.write_text(text, encoding="utf-8")
    return len(emit_all_xaga_patches())


if __name__ == "__main__":
    import sys

    if len(sys.argv) >= 3 and sys.argv[1] == "--sync-profile":
        n = sync_profile_toml(sys.argv[2])
        print(f"synced {n} patch(es) into {sys.argv[2]}")
    else:
        ps = emit_all_xaga_patches()
        for k, v in ps.items():
            print(f"  {k:28s} bin@0x{v['body_off']:05X}  len={len(v['write']) // 2:3d} B")
        print("OK core/mirror_xaga.py")

# Cross-Arch C Slot SDK & API Guide (`slot_c/`)

**Language:** [简体中文](./SLOT-C-GUIDE_zh-CN.md) | English

If you want to add custom boot-menu actions, build your own diagnostics, or share one codebase across **ARM64** and **ARMv7 (32-bit)** MediaTek devices, `slot_c/` lets you write hot-swappable slot modules in standard freestanding C11 — no hand-written assembly and no mirror rebuild required.

```mermaid
flowchart LR
  SRC["Single C11 Source<br/>slot_c/src/slot_universal.c"]
  SRC -->|"clang --target=aarch64-none-elf<br/>lld -m aarch64elf"| A64["ARM64 SLTX<br/>(MTK OS4 / OS5)"]
  SRC -->|"clang --target=armv7a-none-eabihf<br/>lld -m armelf"| A32["ARMv7 SLTX<br/>(MTK v5 / 32-bit)"]
  A64 --> EMU64["Unicorn ARM64<br/>8 Events + Neg-Controls"]
  A32 --> EMU32["Unicorn ARM32<br/>8 Events + Neg-Controls"]
```

---

## 1. SDK Layout

```text
slot_c/
├── include/lk_l1_api.h    # Frozen 26-entry L1ApiTable, UiState (64 B), PolicyPage (32 B), L1ApiExtV2
├── link.ld                # Flat PIC linker script (.text.entry pinned at offset 0x0; zero writable .data/.bss)
├── src/slot_universal.c   # Single-source reference module (all 8 standard events + fail-closed checks)
└── build_slot_c.py        # Dual-arch build, SLTX dual-CRC32 packing & ARM64/ARM32 Unicorn test suite
```

---

## 2. Frozen ABI & Runtime Structures

### `L1ApiTable` (26 Entries, ABI-Frozen)

The mirror loader passes `L1ApiTable *api` into `slot_entry()`. The table has strictly 26 pointer-sized entries (**208 B on ARM64, 104 B on ARMv7**), locked at compile time by `_Static_assert` in `lk_l1_api.h` to stay byte-for-byte aligned with `core/v24_patches.py`.

- **Mandatory entry guard**: `slot_entry()` checks `api->magic` first (`LKAPV1\0\0` on ARM64, `LKA1` on ARMv7) and returns `0` fail-closed on any mismatch.
- **Forward-compatible extensions**: Optional platform primitives outside the 26 core slots (`mblock_alloc`, `vmm_alloc_physical`, `avb_ops`) are exposed through `L1ApiExtV2` (magic `LEX2`) without changing `L1ApiTable`.

### Key Structures & Constraints

- **`UiState` (64 B)**: Lives in mirror-provided BSS and tracks menu selection, first-frame draw flag, `POLICY` flags, and console forwarding state.
- **`PolicyPage` (32 B)**: Persisted on the work slot at `0x7F0000` (recommended default: `lk_a`) with magic, version, and IEEE CRC32; always validate the existing page before writing back.
- **Zero writable globals**: Slot modules execute from an `RO+X` arena. `link.ld` pins `.text.entry` at offset `0x0` and forbids writable `.data`/`.bss`; keep mutable state on the stack, in `UiState`, or in the 64 KiB scratch RAM.

---

## 3. 8-Event Dispatch Model

The mirror calls `slot_entry(...)` at each boot milestone with an `EVT_*` event ID:

| Event ID | Macro | Trigger & Standard Behavior |
|---|---|---|
| `0` | `EVT_LEGACY_STG1` | Host temporary RAM liveness check; emits arch tag via `api->info` (`SLTX-C:A64_ALIVE` / `A32_ALIVE`) |
| `1` | `EVT_EARLY_INIT` | Early init right after slot load; resets `UiState.drawn` and emits `SLTX-C:EARLY_INIT` |
| `2` | `EVT_FASTBOOT_LOGO` | Fastboot logo hook; returns `1` to take over display when `UiState.policy_flags & POLICY_FLAG_SLOT_EXEC`, else `0` for stock fallback |
| `3` | `EVT_FASTBOOT_TICK` | Non-blocking keypad poll; detects volume-key edges to update `UiState.sel`, returns `2` on dual-volume combo |
| `4` | `EVT_BOOT_BANNER` | Pre-Linux handoff; emits boot banner when `POLICY_FLAG_MODE_BANNER` or `POLICY_FLAG_BOOT_BANNER` is enabled |
| `5` | `EVT_FASTBOOT_BOOT` | `fastboot boot` payload; reference handler validates full 8-byte `ANDROID!` or PE/COFF `MZ` + `PE\0\0` and copies into a 4 KiB-aligned buffer via `api->memalign`; invalid payloads call `api->fastboot_fail` and return `0` |
| `6` | `EVT_ISSUE_TICKET` | Issues a one-shot boot ticket; reads work-slot `POLICY@0x7F0000`, checks magic/version/IEEE CRC32, increments `boot_ticket` (capped at 16), and writes back; refuses corrupt pages (xaga's `fbui_xaga` slot module implements events 6 and 7 on the same contract, with dispatchers on both `cmd_reboot` and `cmd_reboot_recovery_common`) |
| `7` | `EVT_REMOTE_CMD` | Host remote control: `1`=PING, `2`=RESET_AB_RETRY (verifies `misc@0x800` `BCAB` magic + existing CRC32 before writing `tries=7/7`; **skip on devices without `BCAB`**), `3`=STATUS, `4`=UI_STATE, `>=0x100`=bounds-checked 64 B `expdb` ring page read (Z8/Y7s and xaga all use the trailing 2 MiB window of the partition, header in the last 4 KiB -> 32768 pages; xaga's `expdb` partition is 128 MiB with the window base at `0x7E00000`) |

> [!NOTE]
> The `EVT_FASTBOOT_BOOT` handler in `slot_universal.c` is a minimal reference skeleton. For the full out-of-PMM `mblock_alloc` + `AvbOps` + auto-AVB footer implementation, see `core/fbui_pro.py` and [**RAM `fastboot boot` & UEFI Handoff**](./FASTBOOT-BOOT.md).

---

## 4. Building & Dual-Arch Emulation

Requires `clang`, `lld`, and `llvm-objcopy` (on Windows, MSYS2 `mingw-w64-clang-x86_64-clang`/`lld` or official LLVM; auto-discovered via `PATH`, `LLVM_DIR`, `CLANG_DIR`, or `MSYS2_ROOT`).

```bash
# Compile ARM64 + ARMv7, pack SLTX, and run 8-event + negative-control Unicorn suite
python slot_c/build_slot_c.py

# Build ARM64 only
python slot_c/build_slot_c.py --arch arm64

# Compile only to a custom output directory (skip emulation)
python slot_c/build_slot_c.py --no-emu --out-dir out/slot_c
```

`build_slot_c.py` automatically:

1. Compiles ARM64 and ARMv7 with `-std=c11 -ffreestanding -nostdlib -fno-builtin -fno-stack-protector -fPIC -Os -Wall -Wextra -Werror` into flat position-independent binaries.
2. Packs both into `SLTX` containers and validates header + body CRC32 via `core.slotfmt.verify_slot_package()`.
3. Runs all 8 events plus negative controls (bad API magic, truncated `ANDROID!`, corrupt `POLICY` CRC, corrupt `BCAB` CRC, out-of-bounds `expdb` page) in Unicorn for both ARM64 and ARM32.

---

## 5. Small-Partition Strategy for ARMv7 (MTK v5)

Modern ARM64 MediaTek `lk_a` / `lk_b` partitions are typically 16 MiB, leaving room to place `SLTX` directly at `0x700000` on the declared work slot (recommended default: `lk_a`).

Older **MTK v5 (ARMv7)** `lk` partitions are often only 1–4 MiB. To handle this cleanly, the slot loader decouples storage via `(slot_part, slot_off)` in the device profile: small-partition ARMv7 devices can store `SLTX` at any unused offset on another partition (such as `expdb`, `para`, or `misc`) while keeping the exact same C module source and host protocol.

### Host-side USB control (`oem stg1`)

Mirrors with the upgraded ARMv7 `oem stg1` handler can hot-update the slot module, rewrite the `POLICY` page, and dispatch remote commands over USB without re-flashing the whole `lk` partition:

```bash
python scripts/lk32_ctl.py --serial <SN> slot path/to/module.sltx     # stage + `oem stg1 slot`
python scripts/lk32_ctl.py --serial <SN> policy --enable --dbglog on  # stage + `oem stg1 policy`
python scripts/lk32_ctl.py --serial <SN> remote ping                  # `oem stg1 remote 0x1`
python scripts/lk32_ctl.py --serial <SN> expdb --page 0 --count 16    # 64 B expdb ring pages
python scripts/lk32_ctl.py --self-test                                # offline validation only
```

ARM64 devices (Z8 / xaga) use the same wire protocol through `scripts/slot_ctl.py remote`:

```bash
python scripts/slot_ctl.py --serial <SN> remote ping      # `oem stg1 remote 0x1`
python scripts/slot_ctl.py --serial <SN> remote status    # `REMOTE:STATUS_A64`
python scripts/slot_ctl.py --serial <SN> remote ui        # `UI:AMBIENT_OK` etc.
python scripts/slot_ctl.py --serial <SN> remote expdb:0   # expdb ring page 0, 64 B
```

The device validates magic/version/header CRC/body CRC/bounds before writing to the declared work slot and reloads immediately; malformed packages fail closed with `LKF: bad package`. `lk32_ctl.py` re-validates the package, the `POLICY` CRC32, `expdb` page bounds, and `[slot_policy]` redlines before spawning `fastboot`.

---


## 6. Customization Guidelines

1. **Validate first, fail closed**: verify magic bytes, lengths, bounds, and CRC32 before touching flash or hardware state; on invalid input, return `0` and let stock LK take over.
2. **Never hardcode device addresses**: call display, block I/O, keypad, allocator, and logging exclusively through `L1ApiTable` so your module compiles cleanly across firmware versions and architectures.
3. **Add Unicorn negative controls before flashing**: whenever you add a new command or event path, test both valid and malformed inputs in `slot_c/build_slot_c.py` before deploying to your work slot with `scripts/slot_ctl.py`.

# Can I Use LK-Forge on My Device?

**Language:** [简体中文](./COMPATIBILITY_zh-CN.md) | English

Before extracting images or setting up a porting workspace, take a few minutes to verify whether your device meets the requirements. LK-Forge modifies the device bootloader, so checking hardware and firmware boundaries upfront saves hours of guesswork and helps prevent avoidable bricks.

> [!CAUTION]
> Modifying the `lk` bootloader image carries brick risk. If Preloader refuses to boot a modified image and your device has neither an untouched fallback slot nor a proven low-level recovery path, the device may fail to boot. Always back up your stock images first.

## Quick Checklist

Your device is a good candidate for LK-Forge if all four points below hold:

1. **SoC & bootloader**: A MediaTek SoC booting through **Preloader -> Little Kernel (LK) -> Linux / Fastboot**.
2. **Boot policy**: Your Preloader can boot a modified (or re-signed) `lk` image.
3. **Recovery safety net**: Dual A/B `lk` slots so one slot stays untouched as a fallback, or a low-level recovery method you have already tested.
4. **Stock image on hand**: An unmodified stock `lk.img` matching the exact firmware currently installed on the device.

Below is the reasoning behind each requirement.

---

## 1. Architecture & SoC Support

LK-Forge only supports **MediaTek Little Kernel (LK)** platforms. Bootloaders from Qualcomm (ABL/XBL), Samsung Exynos, HiSilicon Kirin, or Unisoc are not supported.

Within MediaTek platforms, 64-bit and 32-bit targets have different levels of tooling support:

| Architecture | Mirror Build & Porting Wizard | Cross-Arch C Slot SDK (`slot_c/`) | Notes |
|---|---|---|---|
| **ARM64 (64-bit LK2)** | Full support | Full support | `port_wizard.py`, `build/orchestrate.py`, and the dual-theme boot menu target ARM64 |
| **ARMv7 (32-bit legacy LK)** | Manual bring-up | Full support | `slot_c/` compiles & emulates ARMv7 modules with decoupled partition storage, while mirror patching is manual |

If you are unsure whether your stock `lk.img` is ARM64 or ARMv7, `python scripts/port_wizard.py init` automatically inspects the MTK container and detects the architecture.

---

## 2. Preloader Boot Chain & Image Signature Verification

A MediaTek device powers up in this order:

```text
BootROM -> Preloader (BL2) -> Little Kernel (LK) -> Linux / Fastboot
```

The critical detail is that **Preloader loads and verifies LK before jumping into it**. Most production devices enforce image signature verification inside Preloader (such as MTK CERT2 certificate chains, AVB checks, or vendor boot policies).

Before flashing a patched `lk` image, verify which situation applies to your device:

- **Case A: Your current boot policy accepts an unsigned or self-signed `lk` image** — The mirror image built offline can be flashed directly to the work slot for testing.
- **Case B: Preloader requires a specific signature format** — You must configure a compatible signing toolchain locally (for example via `LK_FORGE_MTKSIGN` in `.env.local`) to re-sign the output; otherwise Preloader will reject the image at boot.
- **Case C: Preloader strictly rejects any modified `lk` image and you have no signing or recovery path** — **Do not flash LK-Forge on this device.**

> [!NOTE]
> LK-Forge is strictly an offline bootloader build, emulation, and modularity platform. It does **not** include exploits to bypass hardware fuses or defeat vendor cryptographic signing.

---

## 3. Why Dual A/B Slots Are Essential

Most modern ARM64 MediaTek devices ship with dual `lk_a` and `lk_b` partitions. LK-Forge asks every porter to explicitly declare two distinct roles in their device profile:

- **Work slot (`work`, recommended default: `lk_a`)**: The only slot where you flash the LK-Forge mirror and hot-swappable slot payload.
- **Fallback slot (`fallback`, recommended default: `lk_b`)**: Kept 100% stock and **never flashed**.

The reason is practical: if a hook in the work slot misbehaves, hangs, or triggers a watchdog reset, switching back to the untouched stock fallback slot still drops you cleanly into native bootloader `fastboot` so you can inspect crash logs or re-flash.

- **Hard rules**: Never flash the fallback slot, and never touch `preloader` (`preloader_a` / `preloader_b`).
- **Single-slot (non-A/B) devices**: Older devices with only one `lk` partition have no slot fallback. Do not proceed unless you have already verified a low-level recovery method (such as hardware download mode with a working stock firmware package).

---

## 4. Supported Reference Device vs. Porting a New Device

Hardware-verified devices (the table *is* the capability boundary -- anything not
listed should be treated as unported):

| Device | Platform / LK | Profile | Verified capabilities |
|---|---|---|---|
| **iQOO Z8** | MT6896 · ARM64 LK2 · A/B | `profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml` | Full L0-L3: write guard, `oem stg1` + SLTX, `fetch:` readback, Classic ABL / Deep Space Aurora slot UI, RAM `fastboot boot`, `.efi` UEFI handoff |
| **Xiaomi xaga** (Redmi Note 11T Pro) | MT6895 · ARM64 LK2 · A/B | `profiles/devices/xiaomi/xaga/fw/fix12.toml` | Write guard + `expdb` logging, `oem stg1` + SLTX, `oem stg1 remote` diagnostics (PING / STATUS / UI_STATE / 64 B `expdb` paging), **panic takeover** (`_panic` marks the next boot for fastboot and resets instead of spinning, keeping the crash context in `expdb`), **L2**: `EVT_ISSUE_TICKET` (a `fastboot reboot` adds one `POLICY.boot_ticket`, which is what lets the forced gate pass a single boot), Orange-State warning 5 s -> 0.3 s (gated on `FLAG_SLOT_EXEC`), **partial L3**: `FLAG_UI_CLASSIC` theme switch (menu + badge palettes via `slot_ctl.py policy --ui classic|ambient`), menu selection slide (6 frames ~96 ms, box only, one `disp_update` per frame), `fbui_xaga` boot-menu slot module (early/warning-screen badge), `fetch:` readback, RAM `fastboot boot` (via `AvbOps->get_preloaded_partition`); **no UEFI stack, so no `.efi` handoff** |

> xaga's stock LK boots through `mt_boot -> boot_linux_fdt` and ships no UEFI
> loader; its RAM `fastboot boot` also needs no AVB footer synthesis, because
> verification errors are already tolerated in the Orange-State boot state.
> xaga's L3 status (measured): the panel is LCD, so **AOD burn-in saver does not apply**;
> `mt_disp_update` ignores its (x,y,w,h) arguments and commits the whole frame every time (the
> `0x51020410` global it reads is the framebuffer base; the four words printed as "ROI" are just a
> debug dump) at **2.2 ms per call** (50 calls = 110 ms, measured with a STG1RUN probe writing
> `lk_a@0x783000`) -- so 60 FPS animation is inside the budget. Shipped so far: the
> `FLAG_UI_CLASSIC` palette switch and the **menu selection slide**: on a selection change the
> highlight box travels to the new row in 6 frames paced by `current_time()` at 16 ms per frame
> (one 60 Hz refresh; ~96 ms, one `disp_update` at 2.2 ms per frame). Only the box moves: each
> frame erases the previous box, repaints the crossed rows, draws the box and then repaints those
> rows' labels on top, so the letters never travel (the first version carried the white label with
> the box and smeared eight copies of it across the menu -- visible on device, dropped). An invalid
> index or a missing clock falls back to one repaint.
> The slide is covered by per-frame pixel probes in `verify/emu_fbui_xaga.py` (three negative
> controls red) and was confirmed by hand on the device: the box slides, the labels stay put and
> nothing ghosts (the first version dragged the white label along and read as text ghosting on
> device). The slot module is installed with `oem stg1` and read back byte-identical through
> `fastboot fetch lk_a`. The `slot_c/` ARM64 slot is 58008 B (SLTX 58040 B, under the
> 64 KiB cap) and its 26-entry `L1ApiTable` matches xaga slot-for-slot, so it is a viable route for
> the Aurora asset pack / animations later; three adapters are still missing: `api->key_pressed` is
> `detect_key(key_index)` on xaga (a key *code* on Z8/Y7s), `video_ctx`/`pwr_seq_ptr` are NULL and
> must be tolerated, and `SlotUiExt` ("LXE3", asset offset + device strings) is only passed by the
> ARMv7 mirror today.
> xaga's ticket and warning-delay hooks are both POLICY-gated. `fastboot reboot` ends in `cmd_reboot`, so the
> EVT_ISSUE_TICKET(6) trampoline hangs off that `bl platform_halt`; the slot module reads, verifies,
> increments and writes back `POLICY@0x7F0000` with its own IEEE CRC32 and refuses corrupt pages or short
> writes. Both boot-warning screens (state==2 and state 1/3) go through the same `bl spin(5000000)` hook:
> with `FLAG_SLOT_EXEC` set the wait drops to 0.3 s, otherwise the stock 5 s stands. Measured
> `fastboot reboot` -> adb visible: 22-23 s at 0.3 s, 26-27 s at 5 s (three A/B rounds).
> xaga's panic takeover replaces the `bl platform_halt(HALT, SW_PANIC)` at the tail of `_panic()`:
> the trap writes the `NONRST2_BOOT_BOOTLOADER` mark and calls
> `platform_halt(REBOOT, SW_RESET)`. Stock panics after `mt_boot_entry()`'s `mtk_wdt_config(0)`
> spin forever with interrupts disabled and no watchdog (only a 10 s power-key reset recovers);
> with the trap the phone resets at once, the next boot lands in diagnostic fastboot, and
> platform_halt's callback chain flushes the ring log so the panic line survives in `expdb`.
> xaga's forced-fastboot gate hooks the `bl get_boot_mode` call inside `mt_boot_init`: an
> abnormal reset (`platform_get_boot_reason()` 3/9/10/33, or 4 with a non-zero
> `exp_type`/`wdt_status`) goes straight to fastboot; otherwise only a `POLICY` with
> `boot_ticket > 0` or `FLAG_AUTO_BOOT` (bit1) lets the boot proceed, everything else lands
> in fastboot. Stock META/FACTORY/RECOVERY/KPOC and every boot-menu pick (non-zero
> `boot_mode`) are never overridden. xaga has no Z8-style `BCAB` `misc` channel, so
> `AUTO_BOOT` is a permanent pass with no tries counter -- use one-shot `boot_ticket`
> values to catch a boot loop.
> A feature can exist on one device and not on another -- read the table instead
> of assuming the Z8 feature set carries over.

- **Other MediaTek ARM64 devices**: Use the built-in porting wizard together with your own stock `lk.img` to locate symbols and verified caves.

> [!CAUTION]
> **Never flash a built image from another device or a different firmware version.** Even minor OTA updates on the same phone shift function offsets and cave locations inside LK. The builder verifies the stock SHA-256 before patching and refuses mismatched inputs.

---

## 5. What You Need Before Starting

Gather these items before starting the porting workflow:

- **Unmodified stock `lk.img`**: Matching your exact installed firmware, kept as a read-only backup on your PC.
- **Working native `fastboot` connection**: Android Platform-Tools installed, with your device reachable in native bootloader mode (**not** user-space `fastbootd`).
- **Python 3.11+**: For the offline builder, profile validator, and Unicorn CPU emulation (`pip install -r requirements.txt`).
- **A disassembler (when porting a new device or firmware)**: **IDA Pro** or **Ghidra** to confirm candidate function addresses and cave executability.
- **(Optional) LLVM toolchain**: `clang`, `lld`, and `llvm-objcopy` if you want to build freestanding C slot modules under `slot_c/`.

## Next Steps

- Want to understand why LK-Forge splits the bootloader into two zones? Read [**How It Works**](./HOW-IT-WORKS.md).
- Ready to check your environment and build or port a device? Continue to [**Getting Started & Device Porting**](./PORTING.md).

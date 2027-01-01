# How It Works: MediaTek LK and the Two-Zone Architecture

**Language:** [简体中文](./HOW-IT-WORKS_zh-CN.md) | English

Before patching a bootloader, it helps to understand how a MediaTek device boots out of the box and why LK-Forge splits customization into a frozen mirror and a hot-swappable slot.

---

## 1. The Stock MediaTek Boot Chain

On a typical ARM64 MediaTek device, power-on follows a straight line:

```mermaid
flowchart TD
  BROM["BootROM"] --> PL["Preloader / BL2"]
  PL --> LK["Stock Little Kernel (LK)"]
  LK --> HW["Storage & Display Init<br/>(ufs_init / disp_sw_init / drv_video_init)"]
  HW --> LOGO["Draw OEM Boot Logo"]
  LOGO --> MODE{"Enter Fastboot Mode?"}
  MODE -- "No" --> LINUX["Load boot / vendor_boot from flash<br/>(boot_linux_from_storage)"]
  MODE -- "Yes" --> FB["Stock Text Fastboot Loop"]
```

Stock LK is built to hand off to Android as quickly as possible or answer a small set of USB fastboot commands. That leaves a few practical gaps for developers and tinkerers:

- **No interactive boot menu**: Fastboot is usually a few lines of static text with no way to toggle boot flags, inspect live startup logs, or launch UEFI on the device.
- **No zero-flash `fastboot boot`**: Many production MediaTek LK builds strip out RAM kernel booting, forcing repeated writes to flash partitions when testing kernels or recoveries.
- **Limited crash visibility**: When early LK or kernel boot fails, diagnosing the fault without a serial cable or structured log dump quickly turns into guesswork.

---

## 2. Why In-Place Zero-Cave Patching Hits a Wall

The simplest way to patch a binary bootloader is to find zero-filled alignment gaps inside the LK image and place small patches there. That works for one or two tiny tweaks, but it breaks down quickly once you want a real UI, bitmap fonts, live log forwarding, or full RAM `fastboot boot`:

1. **Cramped space**: Executable zero caves inside stock LK containers are often only a few hundred to a few thousand bytes wide; every feature competes for the same bytes.
2. **Slow, risky iteration**: Adjusting a menu layout or fixing a small bug forces you to rebuild, re-sign, re-flash, and cold-boot the entire `lk` image every single time.
3. **Poor portability**: Hand-placed cave assembly tends to hardcode firmware-specific offsets, making every OTA update or new device a near-complete rewrite.

---

## 3. The LK-Forge Solution: Two-Zone Modularity

Look at the partition table instead: modern ARM64 MediaTek `lk_a` / `lk_b` partitions are commonly 16 MiB, while the stock LK image occupies only the first few MiB, leaving megabytes of unused space at the tail of the partition.

LK-Forge divides the system into two clean layers:

| Zone | Location | Update Cadence | Responsibility |
|---|---|---|---|
| **Zone 1: Frozen Mirror** | Front of the work slot (stock `lk` image body) | Patched once, rarely touched | Holds a minimal set of hooks, the 26-entry L1 API table, and a compact resident slot loader |
| **Zone 2: Hot-Swappable `SLTX` Slot** | Tail of the work slot (ARM64 default `0x700000`, `POLICY` page at `0x7F0000`) | Hot-swappable anytime without re-flashing or re-signing LK | Hosts the boot menu, theme assets, crash diagnostics, `fastboot boot`, UEFI handoff, and custom C modules |

> [!NOTE]
> On older **ARMv7 (32-bit)** devices where the `lk` partition is only 1–4 MiB, the slot loader decouples storage via `(slot_part, slot_off)` in the device profile so the `SLTX` module can live at a spare offset on another partition while keeping the same C module code.

### Boot-Time Lifecycle

```mermaid
flowchart TD
  PL["Preloader / BL2"] --> MIRROR["LK-Forge Mirror"]
  MIRROR --> VINIT["Hook: after drv_video_init"]
  VINIT --> LOAD["Slot Loader<br/>Verify POLICY + SLTX dual CRC32"]
  LOAD -- "Disabled or invalid" --> FALLBACK["Clean fallback to stock LK"]
  LOAD -- "Verified" --> ARENA["Map isolated 2 MiB RO+X arena<br/>+ 64 KiB scratch RAM"]
  ARENA --> E1["EVT_EARLY_INIT"]
  E1 --> GATE{"smart_fbgate<br/>crash / forced gate check"}
  GATE -- "Normal boot" --> E4["EVT_BOOT_BANNER"] --> LINUX["Stock boot_linux_fdt"]
  GATE -- "Fastboot" --> E2["EVT_FASTBOOT_LOGO"]
  E2 --> LOOP["EVT_FASTBOOT_TICK<br/>key polling & dual-theme menu"]
  LOOP --> CMD{"Host USB command"}
  CMD -- "fastboot boot" --> E5["EVT_FASTBOOT_BOOT<br/>RAM redirect / UEFI handoff"]
  CMD -- "fetch / expdb" --> DIAG["Partition readback & crash logs"]
```

This split gives you three concrete advantages:

1. **Minimal, stable mirror**: Complex features stay out of the LK binary. The mirror turns key boot milestones into 8 standard events (`EVT_*`) and exposes display, block I/O, keypad, logging, and memory primitives through the frozen 26-entry `L1ApiTable`.
2. **Fail-closed by default**: The loader validates the 32-byte `POLICY` page (magic, version, CRC32) and the `SLTX` container (header and body CRC32). If the slot is disabled or corrupted, the mirror falls back cleanly to stock LK behavior.
3. **Crash safety + dual-slot net**: `smart_fbgate` inspects reset status before jumping into Linux (on xaga the same decision hangs off the `get_boot_mode()` call inside `mt_boot_init`: an abnormal reset, or a `POLICY` with neither a boot ticket nor `AUTO_BOOT`, lands in fastboot). Paired with an untouched stock fallback slot (recommended default: `lk_b` fallback, `lk_a` work), a failed experiment still leaves a safe route back to native fastboot and `expdb` crash logs.

---

## 4. On-Device UI Showcase

The resident boot menu ships with two switchable themes: **Classic ABL** (compact engineering console) and **Deep Space Aurora** (modern graphical layout).

<table align="center">
  <tr>
    <td align="center">
      <img src="./assets/ui-classic-abl.png" alt="Classic ABL live framebuffer UI" height="480" />
    </td>
    <td align="center">
      <img src="./assets/ui-ambient-aurora.png" alt="Deep Space Aurora theme" height="480" />
    </td>
  </tr>
  <tr>
    <td align="center"><sub><strong>Classic ABL</strong> (Live Hardware FB)</sub></td>
    <td align="center"><sub><strong>Deep Space Aurora</strong> (Aurora Theme)</sub></td>
  </tr>
</table>

| UI Section | What It Provides |
|---|---|
| **Interactive boot menu** | Boot Android, enter Recovery, enter FastbootD, chainload UEFI, or open built-in tools & settings. Volume keys navigate; the power key confirms. |
| **Device & slot status** | Model name, SoC, active A/B slot, remaining retry count, and reset reason at a glance. |
| **Live startup log** | Forwards early LK console messages straight to the screen so you can watch boot progress without UART. |
| **Boot Config toggles** | Toggle `POLICY` flags such as boot banners, live logs, and write-protection options right from the menu. |

---

## Next Steps

- Check whether your device meets the prerequisites: [**Can I Use LK-Forge on My Device?**](./COMPATIBILITY.md).
- Set up your workspace, run offline verification, or bring up a new device: [**Getting Started & Device Porting**](./PORTING.md).
- Learn how zero-flash kernel booting and `.efi` handoff work: [**RAM `fastboot boot` & UEFI Handoff**](./FASTBOOT-BOOT.md).
- Write your own freestanding C slot module: [**Cross-Arch C Slot SDK**](./SLOT-C-GUIDE.md).

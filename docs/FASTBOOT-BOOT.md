# RAM `fastboot boot` and UEFI Handoff (`EVT_FASTBOOT_BOOT`)

**Language:** [简体中文](./FASTBOOT-BOOT_zh-CN.md) | English

When debugging a custom kernel, recovery image, or UEFI application, flashing the `boot` partition on every test iteration is slow and risky. LK-Forge restores ABL-style `fastboot boot` through two-zone cooperation: the image runs straight from RAM through the full stock boot chain with **zero flash writes**.

> [!NOTE]
> RAM `fastboot boot` is an extension provided once an LK-Forge mirror and slot are active on your work slot. It is not built into stock MediaTek LK.

---

## 1. How It Works

```mermaid
sequenceDiagram
  participant Host as Host (fastboot boot)
  participant Mirror as LK-Forge Mirror (84 B stub)
  participant Slot as SLTX Slot (EVT_FASTBOOT_BOOT)
  participant Stock as Stock LK (boot_linux_fdt)

  Host->>Mirror: download boot.img / app.efi + "boot"
  Mirror->>Slot: slot_entry(..., x3=5, x4=FastbootBootArgs*)
  alt ANDROID! boot.img
    Slot->>Slot: mblock_alloc + vmm_alloc_physical + copy + zero-fill (0 B bulk LK heap)
    Slot->>Slot: patch boot_a/boot_b bdev->read + AvbOps->get_preloaded_partition
    Slot-->>Mirror: return 1
    Mirror->>Stock: tail-jump cmd_continue -> full stock boot (zero flash writes)
  else MZ (PE/COFF .efi)
    Slot->>Slot: write one-shot EFI1 mailbox @ PA 0x8F000000
    Slot->>Stock: uefi_launch -> UEFI BDS LoadImage + StartImage
  end
```

Android boot v3/v4 involves `vendor_boot`, DTBO, bootconfig, and AVB verification. Re-implementing thousands of lines of parsers inside small LK zero caves is fragile and drifts from OEM behavior. Instead, LK-Forge uses **in-RAM block-device redirection**:

### Mirror Side (`core/v24_patches.py`)

The mirror carries only an **84-byte forwarding stub** and a **49-byte command registration trampoline**. It registers `"boot"` and forwards `(download_base, download_size)` on the caller stack to the resident slot module via `EVT_FASTBOOT_BOOT` (`x3 = 5`), leaving `UI_STATE+0x38` (`dputc_cb`) intact.

### Slot Side (`core/fbui_pro.py`)

When the slot detects an `ANDROID!` (8-byte magic) boot image, it performs three steps:

1. **Out-of-PMM staging and 32 B `free()` shim**
   - Stock LK's PMM heap is tight; allocating 96 MiB from LK's heap starves `vendor_boot` loading later.
   - The slot allocates `stage_size + 4 KiB` (`stage_size = max(96 MiB, align_up(dl_size, 4 KiB))`) outside LK's 352 MiB PMM via `mblock_alloc`, maps it with `vmm_alloc_physical`, copies the downloaded image, and zero-fills the tail.
   - It mirrors a 32-byte miniheap header at `[stage_va - 0x10]` so `boot_linux_fdt`'s unconditional `free()` succeeds without faulting.
2. **Automatic minimal AVB footer for bare `boot.img` images**
   - If the downloaded image already carries an `AVBf` footer at `stage_size - 0x40`, it is left byte-for-byte untouched.
   - If it is a bare `boot.img` without an AVB footer and `dl_size <= stage_size - 0x2000`, the slot synthesizes a minimal unsigned `AVB0` header + `AvbHashDescriptor` at `stage_size - 0x2000` and a 64-byte `AVBf` footer at `stage_size - 0x40`. Oversized bare payloads are never overwritten.
3. **Block-device & AVB preload redirection**
   - Redirects `bdev->read` (`+0x68`) and `bdev->read_block` (`+0x70`) on `boot_a` / `boot_b` / `boot` to `ram_bdev_read` (bounded by `stage_size`, so libavb reads reach both the zero-filled tail and any synthesized `AVB0`/`AVBf` metadata).
   - Hooks `AvbOps->get_preloaded_partition` (`+0x20`) so `avb_slot_verify` uses the staged buffer directly instead of calling `avb_malloc(96 MiB)`, keeping LK heap headroom available for `vendor_boot_a`.
   - Once the slot returns `1`, the mirror tail-jumps to stock `cmd_continue`, running the native `vendor_boot`, DTBO, bootconfig, cmdline, and `boot_linux_fdt` pipeline with zero flash writes.

> [!NOTE]
> `handle_fastboot_boot()` in `slot_c/src/slot_universal.c` is a minimal reference skeleton (`api->memalign` + copy only) and does **not** include the full `mblock` / `AvbOps` / `bdev->read` / auto-AVB footer implementation described above.

---

## 2. Optional PE/COFF `.efi` Handoff (`EFI1` Mailbox)

When `fastboot boot` receives a PE/COFF `.efi` binary (`"MZ"` = `0x5A4D`):

1. The slot stages the `.efi` payload into isolated physical RAM.
2. It writes a one-shot 24-byte `EFI1` mailbox at physical address `0x8F000000`:

```c
typedef struct {
    uint32_t magic;    /* 0x31494645 ("EFI1") */
    uint32_t version;  /* 1 */
    uint64_t efi_pa;   /* physical address of staged .efi */
    uint64_t efi_size; /* byte length of staged .efi */
} Efi1Mailbox;
```

3. The slot invokes the resident UEFI launcher (`uefi_launch`).
4. After `PlatformBootManagerAfterConsole()`, UEFI BDS inspects `PA 0x8F000000`, clears `magic` to `0` (one-shot), and runs the payload via `gBS->LoadImage()` + `gBS->StartImage()`.

---

## 2.5 Device Variant: xaga (MT6895, verified on hardware)

The Xiaomi xaga (Redmi Note 11T Pro) LK2 boots through `mt_boot → boot_linux_fdt`
and has no UEFI stack, so the AVB-footer synthesis / `bdev->read` redirect /
`EFI1` mailbox design above does not apply there.  The xaga variant takes the
minimal route:

- The mirror (`core/mirror_xaga.py`) registers a `boot` forwarding stub; the
  slot module (`core/fbui_xaga.py`) handles slot event 5.
- The slot module copies the downloaded image into a `memalign` staging buffer
  and zero-fills the tail up to the whole `boot_a` partition size (that is the
  length libavb's `load_full_partition()` insists on).
- It installs the callback into **`AvbOps->get_preloaded_partition`** (the
  static `AvbOps ops` in `avb_hal.c` + 0x20, NULL in the stock image); every
  other partition falls back to reading flash.
- This device always boots in the Orange-State (open) state, so
  `boot_vfy_policy() == 0` lets `avb_slot_verify()` tolerate verification
  errors -- a custom `boot.img` needs no AVB footer.
- The `PE/COFF .efi` branch does **not** exist on xaga (no UEFI loader in the
  image).

Stage breadcrumbs: the slot module writes `{u32 'XGB1', u32 id, u64 value}` to
the work slot `@0x780000` (ids 1/2/3/4/5 = entered / stage size decided /
allocated / copied+zeroed / installed, 6 = `preload` served, 0x11..0x13 =
rejection reasons).  After a crash the last reached stage can be read straight
from Android or fastboot, without relying on a paused or wrapped `expdb` ring.

---

## 3. Usage & Verification

### Basic Usage

Make sure your device is in native bootloader fastboot (**not** `fastbootd`) with an active LK-Forge mirror and slot on your work slot:

```bash
# Boot a kernel or recovery image from RAM without touching boot_a / boot_b
fastboot boot /path/to/boot.img

# Chainload a PE/COFF .efi payload (requires a UEFI slot)
fastboot boot /path/to/app.efi
```

> Before testing an experimental kernel, clear `expdb` first (`fastboot erase expdb`). If the kernel panics early and returns to fastboot, run `python scripts/diag_expdb.py --serial <SERIAL>` to inspect the crash log.

### Offline Emulation & Hardware Status

- **Offline Unicorn tests** (run on your PC with no device attached):
  - `python verify/emu_fbboot.py`: verifies `"boot"` registration, fail-closed checks, and `dputc_cb` preservation.
  - `python verify/emu_fbboot_avb.py`: runs 8 test cases (single 32 B shim heap allocation, `mblock_alloc` + `vmm_alloc_physical` staging, `AvbOps->get_preloaded_partition` hit/miss controls, UAF guard, OOM fail-closed, bare-image `AVB0`/`AVBf` synthesis with `stage_size` bound, existing `AVBf` preservation, and oversized bare-image guard).
- **Hardware verification**:
  - Reference **iQOO Z8**: verified end-to-end for both AVB-signed stock boot images and unsigned bare `boot.img` images, with zero flash writes to `boot_a`.
  - **Xiaomi xaga** (variant in 2.5): `fastboot boot` of a 64 MiB `boot.img` whose kernel cmdline was patched boots Android, the marker shows up in `/proc/cmdline` (i.e. the kernel really came from RAM), and the `boot_a`/`boot_b` SHA-256 values are unchanged -- zero flash writes.

For slot policy rules and device setup, see [**Getting Started & Device Porting**](./PORTING.md).

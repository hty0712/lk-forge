# LK-Forge Capability Matrix & Modular Porting Index

**Language:** [简体中文](./CAPABILITIES_zh-CN.md) | English

This index breaks **LK-Forge** into **four progressive layers (L0 → L3)** so porters targeting new MediaTek devices — whether **vivo / iQOO**, **OPPO / realme / OnePlus (OPLUS)**, **Xiaomi / Redmi**, or generic **MTK LK1 / LK2** targets — can **cherry-pick modules à la carte** and bring up capabilities one layer at a time instead of porting the entire reference recipe at once.

> [!TIP]
> **Pick a bring-up tier that matches your goal:**
> - **Safe Recovery Baseline (L0 + L1)**: Mandatory fastboot gate, fallback-slot write guard, `POLICY` switches, and `expdb` forensics — zero UI changes, ideal for Day-1 bring-up on a new OEM LK.
> - **Kernel / UEFI Dev Kit (L0 + L1 + L2)**: Adds zero-flash RAM `fastboot boot` (with automatic AVB footer synthesis) and one-tap `EFI1` UEFI chainloading.
> - **Full Flagship Experience (L0 + L1 + L2 + L3)**: Adds Classic ABL & Deep Space Aurora dual themes, 60 FPS local micro-animations & Push/Pop page transitions, 60 s AMOLED Burn-in Saver (AOD), and the themed bottom USB/flash status bar.

---

## 1. Capability Overview Matrix (L0 → L3)

| Layer | Capability Module | Purpose | Stock LK Prerequisites | Optional / Degrade Behavior | ARM64 | ARMv7 | Guide / Source |
|---|---|---|---|---|---|---|---|
| **L0** | **Two-Zone Loader (Mirror + SLTX)** | Patch stock LK once with a minimal mirror shell; hot-swap features in a separate slot | Free tail space in work slot + `bio_open`/`bio_read` + executable load arena | **Required core** | Verified | Verified | [How It Works](./HOW-IT-WORKS.md) · `core/slotfmt.py` |
| **L0** | **Mandatory Fastboot Gate** | Guaranteed hardware escape hatch into fastboot; never removed | Early key detect or fastboot entry hook | **Required safety redline** | Verified | Verified | [Porting Guide](./PORTING.md) |
| **L0** | **Fallback Write Guard (`CAP_WRITE_GUARD`)** | Blocks `flash` / `erase` against declared fallback slot & `preloader*` per `POLICY` | `fastboot flash` / `erase` wrapper + `POLICY` page | Policy-toggleable; strongly recommended ON by default | Verified | Verified | `core/policy.py` · `verify/emu_write_guard.py` |
| **L0** | **`POLICY` 32 B Switch Page** | Persistent IEEE CRC32-checked feature flags & one-shot `boot_ticket` | Fixed work-slot offset (A64 default `0x7F0000`, Y7s `0x4FC000`) | **Required core** (fails closed on CRC/IO error) | Verified | Verified | `core/policy.py` · `slot_c/include/lk_l1_api.h` |
| **L1** | **`oem stg1` Hot-Load & Strict `fetch:`** | Hot-update slot without reflashing LK; strict `0x` hex partition readback | `fastboot_register` + download buffer pointer | Optional (can also flash slot via host helper) | Verified | Verified | `scripts/slot_ctl.py` · `verify/test_fetch_strict_0x.py` |
| **L1** | **Remote Diagnostics (`EVT_REMOTE_CMD`)** | `PING`, `STATUS`, A/B retry reset, and bounds-checked 64 B `expdb` paging | `L1ApiTable` block reads + `fastboot_info` | **Per-subcommand**: skip A/B reset on non-A/B targets | Verified | Verified | `scripts/forge_remote.py` · `scripts/diag_expdb.py` |
| **L1** | **AEE Panic Forensics** | Enter diagnostic fastboot on early crash and inspect 2 MiB `expdb` tail ring | MTK `expdb` partition & AEE flow | Optional (skip if target lacks `expdb`) | Verified | Verified | `scripts/diag_expdb.py` |
| **L2** | **RAM `fastboot boot` + Auto AVB Footer** | Boot custom kernels/recovery from RAM without touching `boot`; auto-synthesizes AVB0/AVBf footer | `mblock_alloc`/`vmm_alloc_physical` (or platform RAM allocator) + `AvbOps` / Linux boot chain | Optional; independent of L0/L1 | Verified | Verified | [RAM `fastboot boot` Guide](./FASTBOOT-BOOT.md) |
| **L2** | **`EFI1` Mailbox UEFI Handoff** | Validate and chainload PE/COFF `.efi` payloads from menu or `fastboot boot` | 4 KiB-aligned RAM + target UEFI entry convention | Optional (skip if not using UEFI) | Verified | Skeleton ready | [RAM `fastboot boot` Guide](./FASTBOOT-BOOT.md) |
| **L2** | **Early Smart Gate / `boot_ticket` / Orange Skip** | Policy-driven menu vs. auto-boot, one-shot reboot ticket, and Orange State skip | Pre-`boot_linux_from_storage` hook + warning delay site | Optional (each gated by `POLICY` bits) | Verified | Verified | `core/arm32_mirror.py` · `verify/emu_arm32_y7s.py` |
| **L3** | **Classic ABL Boot Menu** | Pure-ASCII high-contrast menu + live Boot Config switch table; zero external assets | Framebuffer base/stride + `mt_disp_update` + vol/power keys | Optional (best first UI step without assets) | Verified | Verified | `slot_c/include/abl_fbui.h` |
| **L3** | **Deep Space Aurora Theme** | Modern dark-aurora card UI with AMBA v2 font/icon asset pack & live theme toggle | L3 display + read-only asset pack partition/offset (e.g. `lk2`) | Optional (auto-falls back to Classic ABL if assets absent) | Verified | Verified | `slot_c/include/ambient_fbui.h` |
| **L3** | **60 FPS Micro-Animations & Push/Pop** | Focus pill glide, modal scale + blue↔amber morph, iOS switch glide, horizontal Push/Pop pages | L3 display + `current_time()` ms clock + local `disp_update` | Optional (degrades cleanly when clock frozen or OOM) | `slot_c` verified | Verified | `slot_c/include/ambient_fbui.h` |
| **L3** | **60 s AMOLED Burn-in Saver (AOD)** | 50 s dim notice, 60 s ultra-dim drifting clock, instant wake on key or USB event | `current_time()` ms clock + `POLICY_FLAG_AOD_DISABLE` | Optional (disable via `POLICY` bit on LCD panels; xaga is LCD, so N/A) | `slot_c` verified | Verified | `slot_c/include/ambient_fbui.h` |
| **L3** | **Themed Bottom USB / Flash Bar (`EVT_USB_STATUS`)** | Mutes stock `video_printf` smear and renders 4-state live download/flash/erase/denied bar | Mirror emits `EVT_USB_STATUS (8)` from `download`/`flash`/`erase` | Optional (stays hidden if mirror does not emit event 8) | Verified | Verified | `slot_c/include/lk_l1_api.h` |

> [!NOTE]
> **ARM64 Slot Path**: The single-source freestanding C11 slot in `slot_c/` already builds and passes Unicorn verification for both ARM64 (~57 KiB) and ARMv7 (~65 KiB), including full L3 60 FPS animations and Push/Pop transitions. The existing iQOO Z8 reference script still defaults to the earlier Python-assembled AArch64 slot (`core/fbui_ambient_parts/`, which includes the USB status bar but not yet 60 FPS animations); new ports are encouraged to start with `slot_c/`.

---

## 2. Layer-by-Layer Bring-Up Quick Reference

### L0: Safe Recovery Baseline (First Milestone on Any New Device)

1. **Slot Policy & Write Guard (`[slot_policy]` + `CAP_WRITE_GUARD`)**
   - Declare `work` and `fallback` slots explicitly in `device.toml` (A/B default: `lk_a` / `lk_b`; non-A/B targets such as vivo Y7s use `lk` as work slot while keeping fallback boot intact).
   - `CAP_WRITE_GUARD` must fail closed before any `flash:` / `erase:` when `POLICY` is corrupt, zeroed, or unreadable.
2. **Frozen 26-Entry ABI (`L1ApiTable`)**
   - The mirror resolves up to 26 stock LK primitives (`bio_open/read/write`, `fastboot_info/okay/fail`, `mt_disp_update`, `mtk_detect_key`, `current_time`, `memalign/free`, etc.) into `L1ApiTable`.
   - Once those 26 entries are wired, upper-layer `slot_c/` modules (L1–L3) compile and run with zero hardcoded platform addresses. See [**Cross-Arch C Slot SDK**](./SLOT-C-GUIDE.md).

### L1: Remote Control & Forensics

- **Events**: `EVT_LEGACY_STG1 (0)`, `EVT_REMOTE_CMD (7)`.
- **Trimming note**: On **non-A/B devices** (no `BCAB` struct at `misc@0x800`), omit `REMOTE_CMD_RESET_AB_RETRY (2)` and keep `PING (1)`, `STATUS (3)`, and `EXPDB (>=0x100)`.
- **Verification**: `python verify/test_fetch_strict_0x.py`, `python scripts/diag_expdb.py --help`.

### L2: RAM `fastboot boot` & UEFI Handoff

- **Events**: `EVT_FASTBOOT_BOOT (5)`, `EVT_ISSUE_TICKET (6)`, `EVT_BOOT_BANNER (4)`.
- **Trimming note**: If OEM LK stripped `fastboot boot`, register `"boot"` via `fastboot_register` and route to `EVT_FASTBOOT_BOOT`. Older MTK LK1 targets without `mblock_alloc` / `vmm_alloc_physical` can plug in their native RAM reservation helper while reusing the same AVB0/AVBf footer synthesis logic. If the device already boots in the Orange-State (open) state with `boot_vfy_policy() == 0`, no AVB footer synthesis is needed at all: like xaga, just hand the staging buffer to `AvbOps->get_preloaded_partition` (static `AvbOps` + 0x20, NULL in stock) and let the stock `load_vfy_boot -> boot_linux_fdt` chain run (see section 2.5 of the [RAM `fastboot boot` Guide](./FASTBOOT-BOOT.md)).
- **Verification**: `python verify/emu_fbboot.py`, `python verify/emu_fbboot_avb.py`; details in [**RAM `fastboot boot` & UEFI Handoff**](./FASTBOOT-BOOT.md).

### L3: Dual-Theme UI, 60 FPS Micro-Animations & Live USB Bar

- **Events**: `EVT_EARLY_INIT (1)`, `EVT_FASTBOOT_LOGO (2)`, `EVT_FASTBOOT_TICK (3)`, `EVT_USB_STATUS (8)`.
- **Incremental bring-up**:
  1. Wire framebuffer base/stride, keys, and `mt_disp_update` with zero external assets → enables **Classic ABL** + Boot Config switches immediately;
  2. Stage the AMBA v2 asset pack in read-only storage and pass its address/offset in `SlotUiExt` → enables **Deep Space Aurora**, **60 FPS micro-animations & Push/Pop**, and **60 s AOD**;
  3. Emit `EVT_USB_STATUS (8)` from mirror `download`/`flash`/`erase` wrappers and dynamically mute stock `video_printf` → enables the **themed bottom USB/flash status bar**.
- **Hardware caveats**:
  - If `mt_disp_update(x, y, w, h)` does not support partial dirty rects on a target panel, fall back to a full-screen update inside the mirror wrapper.
  - On ARMv7 targets with strict alignment enabled (`SCTLR.A=1`), compile slot code with `-mno-unaligned-access` and use halfword `ldrh`/`strh` plus 32 B cache-line-aligned `arch_sync_cache_range` for dynamic Thumb-2 RAM patches.

---

## 3. Cross-Vendor MTK LK Quirk Checklist (OPPO / realme / OnePlus / Xiaomi / vivo)

OEM customizations across MediaTek LK1 / LK2 typically diverge in six areas. Check these first when porting beyond vivo / iQOO:

| Area | vivo / iQOO (Reference) | OPPO / realme / OnePlus (OPLUS) | Xiaomi / Redmi & Generic MTK | Porting Guidance |
|---|---|---|---|---|
| **LK Generation & Arch** | Z8: ARM64 LK2; Y7s: ARMv7 LK1 | Newer models ARM64 LK2; older models ARMv7 LK1 | Newer ARM64 LK2 (verified: xaga on MT6895); older ARMv7 LK1 | Run `port_wizard.py scan` first; ARMv7/LK1 follows `core/arm32_mirror.py` + `slot_c/` |
| **Slot & Partition Layout** | Z8: A/B (`lk_a`/`lk_b`); Y7s: non-A/B (`lk`/`lk2`) | Mix of A/B and non-A/B; often adds `oplusreserve*` / UFS write-protect policies | Mostly A/B on recent models | Inspect partition table and verified fallback path first; never assume `lk_a`/`lk_b` names |
| **Preloader Signing Policy** | CERT2 hash-override or target-specific signing policy | Some targets add OEM header/verification checks | Standard MTK Verified Boot / CERT2 | Verify minimal bootability via [**Compatibility Guide**](./COMPATIBILITY.md) before porting features |
| **Fastboot Registration & Buffer** | Standard `fastboot_register` + download buffer | OEM wrappers around command dispatch, download buffer, or `flash` hook sites | Close to stock MTK with minor OEM commands; xaga has no `fastboot boot` and no UEFI stack, download buffer via `mblock_alloc` | Start with L0 Write Guard + `PING` before wiring `EVT_USB_STATUS` |
| **Display Flush (FB / DSI)** | Partial `mt_disp_update` (BGRA / ARGB8888) | Stride and pixel format may differ from panel width (e.g. 1088 stride or RGBA/RGB565) | Occasional custom stride on budget/dual panels | Confirm exact `fb_stride` and pixel order in `SlotUiExt` before enabling L3 |
| **Crash Log Ring (`expdb`)** | 2 MiB tail ring inside `expdb` | `expdb` size/offset varies; some models use additional OEM log partitions | Mostly standard MTK `expdb` | Measure real `expdb` partition size and set `SLOT_EXPDB_RING_OFF` accordingly |

> [!IMPORTANT]
> Found an OEM-specific LK quirk not listed here (such as OPLUS UFS write protection, custom `fastboot` structs, or a new LK2 variant)? Open a **Vendor LK Quirk** issue or start a thread in **Discussions** so we can fold verified workarounds back into this table.

---

## 4. Upstream Releases, ABI Contract & Collaboration

1. **ABI Compatibility Guarantee**:
   - The 26-entry `L1ApiTable` and 64 B `UiState` remain backward-compatible; optional platform primitives are added only via `L1ApiExtV2` (`LEX2`) or new event IDs so existing mirror shells keep working.
   - Every [**GitHub Release**](https://github.com/MengWanYu/lk-forge/releases) includes a **`Porting & ABI Impact`** callout stating whether porters only need to hot-update SLTX or also rebuild the mirror.
2. **Staying in Sync & Reporting Back**:
   - **Follow updates**: Click **Watch → Custom → Releases** on the public repository, or read [`CHANGELOG.md`](../CHANGELOG.md).
   - **Report a bring-up or OEM quirk**: Use the **Device Bring-up** or **Vendor LK Quirk** issue forms (never upload stock binaries or personal device serials).
   - **Contribute a device profile**: Submit a declarative, binary-free TOML profile following [**Getting Started & Device Porting**](./PORTING.md).

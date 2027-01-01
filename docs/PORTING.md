# Getting Started & Porting to a New Device

**Language:** [简体中文](./PORTING_zh-CN.md) | English

This guide covers both running the offline toolchain on your PC and bringing up LK-Forge on a new MediaTek device or firmware version.

> [!IMPORTANT]
> Before starting, read [**Can I Use LK-Forge on My Device?**](./COMPATIBILITY.md) to verify your device's Preloader boot policy and dual-slot recovery net. If you want to cherry-pick specific modules (e.g., L0 Write Guard only or L2 RAM `fastboot boot`) or check cross-vendor OEM quirks (OPPO / realme / OnePlus / Xiaomi), browse the [**Capability Matrix & Modular Porting Index**](./CAPABILITIES.md) first.
>
> **Stock LK vs. LK-Forge extensions**: `oem stg1` slot operations, pulling `expdb` from bootloader, `fetch:` partition readback, and RAM `fastboot boot` are capabilities added **after** flashing and cold-booting an LK-Forge mirror. They are not built into stock MediaTek LK.
>
> **Architecture scope**: The one-click mirror porting pipeline (`port_wizard.py`, `build/orchestrate.py`) currently targets **ARM64 MediaTek LK2**. If you feed an **ARMv7 (32-bit)** stock image, the tools detect the architecture, skip AArch64 scanning, and point you to [`docs/SLOT-C-GUIDE.md`](./SLOT-C-GUIDE.md) for cross-architecture C slot development.

---

## 1. Environment Setup & Offline Self-Check

### 1.1 Install Dependencies and Run `doctor`

You need **Python 3.11+** and `fastboot` from Android Platform-Tools:

```bash
python -m pip install -r requirements.txt
python scripts/port_wizard.py doctor
```

When every required check passes (`DOCTOR: PASS`), your offline build and emulation environment is ready. `clang` (for `slot_c/` C modules) and `mtksign` (only needed if your target requires CERT2 re-signing) are optional.

### 1.2 Create `.env.local`

Create a gitignored `.env.local` file in the repository root with your local image and tool paths:

```ini
LK_FORGE_STOCK_IMG=/path/to/your/stock-lk.img
LK_FORGE_FASTBOOT=/path/to/platform-tools/fastboot
# Optional: only needed if your device's Preloader requires re-signing
# LK_FORGE_MTKSIGN=/path/to/mtksign
# Optional: external OEM re-sign tool. Contract: `python <tool> <in.img> -o <out.img>`
# LK_FORGE_SIGN_TOOL=/path/to/auto_process_mtk.py
```

`LK_FORGE_MTKSIGN` supplies the `verify_mtk_image.py` / `sign_mtk_cert.py`
toolchain that gate **G5** uses (and that the builder uses to insert the CERT2
hash override). Some Preloaders additionally demand that **every** sub-image
carry a full vendor legacy signature; for those set `LK_FORGE_SIGN_TOOL` (or
`--sign-tool`) to your re-sign script. The builder then produces
`lk-forged-signed.img` next to `lk-forged.img`, and **G5 verifies that signed
artifact** because it is the one you flash. `build-verify` lists it as
`mirror_signed` and prints the flash command against it.

What G5 checks: tool-reported part count == image parts counted from raw bytes
(so a lying/truncating tool cannot self-certify), product image-part count ==
stock image-part count, `VALID == parts` with `INVALID == 0`, and the stock side
must itself verify clean. A stock container may legitimately sign only some of
its parts (xaga's `lk_main_dtb` ships unsigned: stock = 4 parts / 3 verifiable);
the re-signed artifact is expected to sign all 4.

### 1.3 Run the Offline Integrity Suite

Before connecting any device, verify the entire offline toolchain locally (never touches hardware):

```bash
python verify/run_all.py
```

This runs 16 mandatory offline checks (skeleton, profile validation, diff gates, Unicorn emulation, ...), plus two stock-image-conditional checks when a stock image is configured in `.env.local` (or the environment): `EMU_V24` (Z8 end-to-end lifecycle) and `EMU_XAGA` (xaga mirror hooks + slot module).

---

## 2. Slot Policy & Safety Rules

Every device declares its own **work slot** and **fallback slot** in `device.toml`:

```toml
[slot_policy]
work     = "lk_a"    # Work slot: the only slot where mirror + slot tail are written (recommended default)
fallback = "lk_b"    # Fallback slot: stays untouched stock (recommended default)
```

If your device's partition layout requires swapping the two roles, declare that in `device.toml`. Whenever `work` changes, you **must rebuild the mirror** because the resident loader opens the work partition name baked in at build time.

> [!CAUTION]
> Five hard rules — never break them:
> 1. **Never flash the declared fallback slot** (default `lk_b`).
> 2. **Never touch `preloader` (`preloader_a` / `preloader_b`)**.
> 3. **Never disable the forced fastboot safety gate**, so a failing work slot can still drop into recovery fastboot.
> 4. **Never flash the mirror from user-space `fastbootd`, and never pass `--disable-verification`**.
> 5. **Use RAM `fastboot boot` to test custom kernels** instead of overwriting stock `boot_a`.

---

## 3. 4-Step Device Porting Workflow

The workflow starts read-only, validates everything offline in Unicorn, and only touches the work slot at the end:

```text
Stock stock-lk.img
   │
   ├─ Step 1: port_wizard.py init          Scaffold three-tier profile + static zero-cave candidates
   ├─ Step 2: port_wizard.py scan + IDA    Read-only symbol scan -> verify 26 L1 APIs, 6 hooks & caves
   ├─ Step 3: port_wizard.py build-verify  Placement check -> build mirror & slot -> run offline gates
   └─ Step 4: Flash & cold-boot verify     Flash work slot only -> SHA-256 readback -> cold boot -> install slot
```

### Step 1: Initialize a Three-Tier Profile (`port_wizard.py init`)

LK-Forge uses three-tier TOML inheritance to separate SoC constants, device settings, and firmware-specific offsets (see [`profiles/README.md`](../profiles/README.md)):

```text
profiles/
├── soc/<soc>.toml                           # Tier 1: SoC shared constants & platform immediates
└── devices/<vendor>/<device>/
    ├── device.toml                          # Tier 2: Device settings ([slot_policy], [features], [screen])
    └── fw/<version>.toml                    # Tier 3: Firmware-specific (sha256, [[sym]], [[patch]], caves)
```

Scaffold a new device profile (example: `acme/phone-x`, firmware `v1.0`):

```bash
python scripts/port_wizard.py init \
  --stock /path/to/stock-lk.img \
  --vendor acme --device phone-x --fw v1.0 \
  --soc mt6896 --model "Acme Phone X" \
  --work-slot lk_a --fallback-slot lk_b
```

The wizard validates the MTK container magic (`0x58881688`), detects the architecture, computes the SHA-256, lists all-zero caves `>= 256 B`, and writes clean `device.toml`, `fw/<version>.toml`, and a per-firmware `fw/<version>.claims.json`. Every symbol starts as `UNKNOWN` and every cave starts with `exec_verified = false`.

---

### Step 2: Read-Only Symbol Scan & Manual Verification (`port_wizard.py scan` + IDA / Ghidra)

Run the read-only scanner to discover candidate symbol addresses:

```bash
python scripts/port_wizard.py scan \
  --stock /path/to/stock-lk.img \
  --profile profiles/devices/acme/phone-x/fw/v1.0.toml
```

`scan` is **strictly read-only** and treats ambiguous hits as unknown:
- `[UNIQUE   ]` (`hits=1`): single match; still verify in IDA or Ghidra before writing `addr`.
- `[AMBIGUOUS]` (`hits>1`): multiple matches; disambiguate manually — the tool never picks blindly.
- `[MISSING  ]` (`hits=0`): no generic pattern matched; locate manually via strings and xrefs.

#### Checklist A: 26-Entry `L1ApiTable` (208 B on ARM64)

| Offset | Name | Purpose | Offset | Name | Purpose |
|---|---|---|---|---|---|
| `+0x00` | `magic` + `CAP` | `LKAPV1\0\0`; `[+0x06]` holds `CAP_WRITE_GUARD` bit | `+0x68` | `boot_reason_ptr` | Boot reason pointer |
| `+0x08` | `info` | `fastboot_info` | `+0x70` | `rc_base` | `ram_console` base (verify `wdt_status`/`exp_type` offsets) |
| `+0x10` | `bio_open` | Open block device by label (`bio_open_label`) | `+0x78` | `mtk_halt` | Reset / power-off entry |
| `+0x18` | `bio_read` | Block device read | `+0x80` | `set_nonrst2` | Write next boot-mode register |
| `+0x20` | `bio_close` | Close block device | `+0x88` | `bio_write` | Block device write |
| `+0x28` | `gd_ptr` | Global display / device descriptor pointer | `+0x90` | `current_time` | Millisecond timer |
| `+0x30` | `fbbase_ptr` | Framebuffer base pointer | `+0x98` | `ui_state` | 64 B BSS `UI_STATE` address |
| `+0x38` | `disp_update` | `mt_disp_update(x, y, w, h)` | `+0xA0` | `wdt_base` | TOPRGU watchdog base VA |
| `+0x40` | `varlist_ptr` | Fastboot variable list head | `+0xA8` | `video_putc` | Stock console single-char output |
| `+0x48` | `key_pressed` | `mtk_detect_key(code)` | `+0xB0` | `video_cls` | Clear screen |
| `+0x50` | `pwr_seq_ptr` | Power-key press sequence counter | `+0xB8` | `video_ctx` | Console context pointer |
| `+0x58` | `log_hdr_ptr` | LK ring-log header | `+0xC0` | `memalign` | Aligned memory allocator |
| `+0x60` | `log_buf_ptr` | LK ring-log buffer | `+0xC8` | `fail` | `fastboot_fail(reason)` |

> To enable Boot UEFI or full RAM `fastboot boot`, also populate the `FbuiProSymbols` platform entries (`mblock_alloc`, `vmm_alloc_physical`, `kernel_aspace`, `avb_ops`, `va2pa`, `decompress_kernel`, `smc_stub`, `boot_jump`, and SoC immediates). Missing any required symbol causes the builder to refuse fail-closed.

#### Checklist B: 6 Mirror Hook Sites

1. After `drv_video_init()` (storage and display ready) -> attach the resident slot loader.
2. Fastboot logo draw site -> dispatch `EVT_FASTBOOT_LOGO`.
3. Fastboot keypad poll loop -> dispatch `EVT_FASTBOOT_TICK` for menu navigation.
4. `platform_dputc` / early console output -> forward live startup logs.
5. `smart_fbgate` before `notify_boot_linux` -> crash detection and forced fastboot gate
   (Z8 hooks the `notify_*` decision site directly; xaga hooks the `bl get_boot_mode` call inside
   `mt_boot_init`, and the gate returns the final `boot_mode`: `0x63` -> fastboot, `0` -> boot Linux,
   any non-zero stock mode is passed straight through).
   (xaga's L1 panic takeover hangs off the `bl platform_halt` at the tail of `_panic()`: mark
   `NONRST2_BOOT_BOOTLOADER`, then `platform_halt(REBOOT, SW_RESET)` -- a stock panic after
   `mtk_wdt_config(0)` would spin forever with no watchdog.)
6. Fastboot command registration -> attach the 84-byte `fb_boot_dispatch` stub for `EVT_FASTBOOT_BOOT`.

Minimal `[[patch]]` entry format:

```toml
[[patch]]
name         = "example_hook_nop"
container    = "lk"           # MTK sub-container name ("lk" for main payload)
body_off     = 0x1000         # Offset relative to payload start (file = body_off + image.payload.bin)
file         = 0x1200         # Optional self-check: image file offset (usually bin + 0x200)
expect_bytes = "00000000"     # Exact stock bytes expected at this offset
write_bytes  = "1f2003d5"     # Replacement bytes (must match expect_bytes length)
note         = "Minimal 4-byte AArch64 NOP example"
```

#### Checklist C: Verifying Executable Caves & Optional Write Guard

Re-inspect zero caves anytime with:

```bash
python scripts/scan_holes.py --stock /path/to/stock-lk.img \
  --profile profiles/devices/acme/phone-x/fw/v1.0.toml --min 256
```

- **Never flip `exec_verified = true` blindly**: static zero-byte scanning cannot prove that the MMU maps a region as `RO+X`. Verify page-table permissions or runtime execution first, then set `exec_verified = true` with a non-empty `provenance` note.
- **Respect loader size bounds**: the resident loader must stay strictly inside its verified mirror cave (the cap comes from that device's profile cave, e.g. 880 B on the iQOO Z8; overflowing refuses the build). Temporary host-staged payloads sent via `oem stg1` run in the RAM download buffer and must never be placed in mirror caves.
- **Optional on-device write guard (`write_guard` & `CAP_WRITE_GUARD`)**: `[features].write_guard` defaults to `true`, enabling `POLICY`-aware write protection for the fallback slot and `preloader` and setting `CAP_WRITE_GUARD` in `L1ApiTable`. If you disable it (`write_guard = false` or `--no-write-guard`), `CAP_WRITE_GUARD = 0` and both boot menu themes automatically hide the `FALLBACK_RO` / `PRELOADER_RO` toggles so no dead switches appear.
- **Slot UI backend (`[slot_ui].backend`)**: `core/slot_ui.py` is the single registry of which slot module a profile may ship; `build-verify` artifacts and `slot_ctl.py install-fbui` both dispatch through it. The default `fbui_pro` (Ambient + AMBA assets + Classic ABL) requires the profile's `fbui_pro` symbol set; a device-local renderer declares `backend = "fbui_xaga"` instead (L1 API table only, no `fbui_pro` symbols, artifact `fbui_xaga.sltx`, installed with `install-fbui --style xaga`). An unknown backend name fails the build instead of silently falling back to another device's module.

---

### Step 3: Offline Build, Conflict Check & Emulation (`build-verify`)

First check patch placement, bounds, and expected stock bytes:

```bash
python scripts/check_placement.py \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  --stock /path/to/stock-lk.img
```

Then build both the mirror image and `SLTX` slot modules and run offline verification (artifacts land in `out/<vendor>/<device>/<fw>/`):

```bash
python scripts/port_wizard.py build-verify \
  --device vivo/iqoo-z8 --fw os5-v24 \
  --stock /path/to/stock-lk.img
```

If any required symbol is `UNKNOWN`, any targeted cave has `exec_verified = false`, or any range overlaps, `build-verify` refuses before writing an image.

Optional: generate a reproducible SHA-256 release manifest, or build cross-arch freestanding C slot modules:

```bash
python scripts/gen_manifest.py \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  --image out/vivo/iqoo-z8/os5-v24/lk-forged.img \
  --sltx out/vivo/iqoo-z8/os5-v24/fbui_ambient.sltx \
  --out-json out/vivo/iqoo-z8/os5-v24/manifest.json \
  --out-sums out/vivo/iqoo-z8/os5-v24/SHA256SUMS

python scripts/gen_manifest.py --verify out/vivo/iqoo-z8/os5-v24/manifest.json

# Optional: compile & emulate ARM64 + ARMv7 freestanding C slot modules
python slot_c/build_slot_c.py
```

Run the full offline integrity suite before touching hardware:

```bash
python verify/run_all.py
```

---

### Step 4: Flash the Work Slot, Read Back & Cold-Boot Verify

> [!NOTE]
> `port_wizard.py` **never flashes a device automatically**. Run each step manually after verifying the serial number and slot name.

1. **Verify your fallback slot**: confirm that booting from your untouched fallback slot (default `lk_b`) reaches native bootloader `fastboot`.
2. **Flash only the declared work slot**:

```bash
fastboot -s <SERIAL> flash lk_a out/vivo/iqoo-z8/os5-v24/lk-forged.img
```

3. **Read back and verify SHA-256**:
   - Right after flashing, read back the mirror span (`0x0..len(lk-forged.img)`) and confirm its SHA-256 matches the build output byte-for-byte.
   - **Important**: after a cold boot, if you read back and diff the entire 16 MiB work partition, **exclude `file 0x606000..0x608000` (8 KiB)** — LK writes runtime `FKU1` / `BVK1` verification records into that ring on its own partition at boot (`scripts/fkun_read.py` and `scripts/probering_read.py` decode these diagnostic rings).
4. **Cold-boot verification** (RAM staging via `oem stg1` alone is not hardware sign-off):

```bash
fastboot -s <SERIAL> reboot-bootloader
```

5. **Install the hot-swappable slot module and enable `POLICY`** (future UI/module updates only need this step, not re-flashing LK):

```bash
python scripts/slot_ctl.py --serial <SERIAL> \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  install-fbui --style ambient --wait-ms 15000

python scripts/slot_ctl.py --serial <SERIAL> \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  policy --enable --dbglog on --banner on
```

> `--style` must match the profile's `[slot_ui].backend` (see [three-tier profile notes](../profiles/README.md)): `fbui_pro` uses `--style ambient` or `--style pro`, `fbui_xaga` uses `--style xaga`. A reboot is required before the newly installed module takes effect (the loader reads it into RAM at boot).

6. **Always pull `expdb` on failure**: erase `expdb` before risky tests (`fastboot erase expdb`). If the device reboots unexpectedly, hangs, or falls back, pull the crash log before changing anything:

```

python scripts/diag_expdb.py --serial <SERIAL>
# without the Z8-private pull tool (or when the device has standard `fetch:`):
python scripts/diag_expdb.py --serial <SERIAL> --pull-mode fetch --partition expdb
```

---

## 4. Troubleshooting

| Symptom / Error | Cause | Fix |
|---|---|---|
| `expect_bytes mismatch` or SHA-256 mismatch during build | Input is not the exact unmodified stock image (already patched or wrong OTA version) | Run `python scripts/port_wizard.py list --stock <lk.img>` to check the SHA-256 and supply the matching unmodified stock image |
| `SlotPolicyError: work and fallback must differ` or `preloader is forbidden` | `[slot_policy]` assigns the same slot to `work` and `fallback`, or references `preloader` | Set distinct non-`preloader` partitions in `device.toml` (recommended default: `lk_a` / `lk_b`) |
| `build-verify` refuses with `UNKNOWN` symbols or `exec_verified=false` | New profiles start fail-closed with all symbols `UNKNOWN` and caves unverified | Run `port_wizard.py scan`, confirm addresses in IDA/Ghidra, fill `addr`, and set `exec_verified = true` + `provenance` only after verifying RO+X permissions |
| `check_placement.py` reports overlap, out-of-bounds, or size overflow | Patch ranges collide or the resident loader exceeds its cave cap | Inspect the conflicting offsets reported by `check_placement.py`; keep host-staged RAM payloads on `oem stg1`, never in mirror caves |
| Host scripts exit `2` reporting missing `fastboot` | `fastboot` is not on `PATH` and not configured | Pass `--fastboot /path/to/fastboot`, or set `LK_FORGE_FASTBOOT=/path/to/fastboot` in `.env.local` |
| Manual `fetch:lk_b:1000:1000` hangs USB or returns shifted bytes | Raw `fetch:<part>:0x<off>:0x<len>` strictly requires a **lowercase `0x` prefix**; bare hex causes host/device byte-count drift | Always use `0x`-prefixed hex (or let `scripts/slot_ctl.py` / `core/fetch_patches.py` format commands). Note: AOSP `fastboot fetch` requires a `getvar:max-fetch-size` frontend on the device and is separate from raw `fetch:` |
| Full-partition readback differs by ~373 B after cold boot | LK writes runtime `FKU1` / `BVK1` verification records to `file 0x606000..0x608000` during boot | Exclude `file 0x606000..0x608000` when diffing a full partition dump, or compare only `0x0..len(lk-forged.img)` |
| `expdb` stops updating or only shows old crashes | MTK `PL_LOG_STORE` pauses log writes after **10 consecutive boots (`0xa`)** without entering Android; `expdb` is also a 2 MiB wrap-around ring buffer | Boot stock Android once with stock `boot.img` to reset the 10-boot counter; run `fastboot erase expdb` before key tests |
| `FALLBACK_RO` / `PRELOADER_RO` missing in Boot Config | Mirror was built with `write_guard = false` / `--no-write-guard`, setting `CAP_WRITE_GUARD = 0` so the UI hides those toggles | Expected behavior; set `[features].write_guard = true` and rebuild/reflash the mirror if you want on-device write-guard switches |
| Device lands in fastboot on every reboot after flashing an image with the forced-fastboot gate | `POLICY` has `boot_ticket == 0` and `FLAG_AUTO_BOOT` (bit1) clear -- the gate is fail-closed | `python scripts/slot_ctl.py --serial <SN> policy --enable --autoboot on` (permanent pass) or `--ticket 1` (one-shot pass) |
| Still shows Classic ABL or stock Logo after installing Aurora | `POLICY@0x7F0000` is disabled/corrupt (falls back to stock), or `ambient_assets.amba@0x720000` is missing/corrupt (falls back to Classic) | Re-run `slot_ctl.py install-fbui --style ambient` (writes both `SLTX` and assets) followed by `slot_ctl.py policy --enable` |
| Flashing rejected due to `fastbootd` or `--disable-verification` | Mirrors must only be flashed in native bootloader fastboot without disabling verification | Run `fastboot reboot-bootloader` and drop `--disable-verification` |
| `diag_expdb.py` says `pull tool not found` | the default puller is a Z8-private tool that other devices do not have | add `--pull-mode fetch` to use the standard `fastboot fetch <partition>` (on WSL with a Windows fastboot.exe also pass `--stage-dir /mnt/c/...`); xaga's `expdb` partition is 128 MiB; the active ring is its trailing 2 MiB window (base `0x7E00000`) with `log_emmc_header` in the last 4 KiB -- `diag_expdb.py` slices a full-partition dump to that window |
| `oem stg1` / `diag_expdb.py` / `fastboot boot` fail on a stock device | Those commands are LK-Forge mirror extensions, not stock LK features | Complete Steps 1–3 offline, flash the mirror to your work slot, and cold-boot into LK-Forge first |
| `port_wizard.py` reports an ARMv7 (32-bit) image | The automated mirror scanner/builder targets ARM64 LK2 | Follow [**Cross-Arch C Slot SDK**](./SLOT-C-GUIDE.md) for ARMv7 slot module development |
| `slot_ctl.py install-fbui` seems to have no effect in the current boot | The slot module is read from the work slot into RAM by the loader **at boot**; an `oem stg1` overwrite does not refresh the copy already loaded | Run `fastboot reboot-bootloader` (or reboot) after installing, then verify |
| `fastboot stage` fails with `cannot load` while driving a Windows `fastboot.exe` from WSL | `fastboot stage <file>` makes the fastboot binary open the file itself, and it cannot see Linux paths | Pass `--stage-dir /mnt/c/...` (or set `LK_FORGE_STAGE_DIR` to a directory under `/mnt/<drive>`); the tools convert it to `C:\...` for fastboot |

---

Further reading: [Can I Use LK-Forge on My Device?](./COMPATIBILITY.md) · [How It Works](./HOW-IT-WORKS.md) · [Three-Tier Profiles](../profiles/README.md) · [RAM `fastboot boot`](./FASTBOOT-BOOT.md) · [Cross-Arch C Slot SDK](./SLOT-C-GUIDE.md).

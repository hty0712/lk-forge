# RAM `fastboot boot` 与 UEFI 交棒（`EVT_FASTBOOT_BOOT`）

**语言 / Language:** 简体中文 | [English](./FASTBOOT-BOOT.md)

调试自定义内核、Recovery 或 UEFI 应用时，反复刷写 `boot` 分区既慢又容易误伤原厂系统。LK-Forge 通过两区协作重新提供 ABL 风格的 `fastboot boot`：镜像只进内存、走完整条原厂启动链、**零刷写闪存**。

> [!NOTE]
> RAM `fastboot boot` 属于刷入并冷启动 LK-Forge 镜区与槽区后提供的扩展能力，并非原厂 MediaTek LK 自带功能。

---

## 1. 工作原理

```mermaid
sequenceDiagram
  participant Host as 主机 (fastboot boot)
  participant Mirror as LK-Forge 镜区 (84 B 转发桩)
  participant Slot as SLTX 槽区 (EVT_FASTBOOT_BOOT)
  participant Stock as 原厂 LK (boot_linux_fdt)

  Host->>Mirror: 下载 boot.img / app.efi + 发送 "boot"
  Mirror->>Slot: slot_entry(..., x3=5, x4=FastbootBootArgs*)
  alt ANDROID! boot.img
    Slot->>Slot: mblock_alloc + vmm_alloc_physical 暂存并补零（不占 LK 大堆）
    Slot->>Slot: 挂接 boot_a/boot_b 的 bdev->read 与 AvbOps->get_preloaded_partition
    Slot-->>Mirror: 返回 1
    Mirror->>Stock: 尾跳 cmd_continue -> 走完整原厂开机链路（零刷写）
  else MZ (PE/COFF .efi)
    Slot->>Slot: 在 PA 0x8F000000 写入一次性 EFI1 mailbox
    Slot->>Stock: uefi_launch -> UEFI BDS LoadImage + StartImage
  end
```

Android boot v3/v4 涉及 `vendor_boot`、DTBO、bootconfig 与 AVB 校验；如果在 LK 空洞里从头重写一套解析器，体积庞大且极易与原厂行为产生细微偏差。LK-Forge 采取了更轻量的**内存块设备重定向**思路：

### 镜区侧（`core/v24_patches.py`）

镜区里只放了一个 **84 字节的转发桩** 和 **49 字节的命令注册跳板**：注册 `"boot"` 命令后，把主机刚下载好的 `(download_base, download_size)` 放在调用者栈上，经 `EVT_FASTBOOT_BOOT`（事件号 `5`）转发给常驻槽区模块，全程不破坏 `UI_STATE+0x38`（`dputc_cb` 实时日志回调）。

### 槽区侧（`core/fbui_pro.py`）

当槽区识别到 `ANDROID!`（8 字节魔数）内核镜像时，会依次完成三件事：

1. **独立物理内存暂存与 `free()` 保护垫片**
   - 原厂 LK 的 PMM 堆空间有限，直接从堆上申请 96 MiB 会导致后续加载 `vendor_boot` 时 OOM。
   - 槽区改用 `mblock_alloc` 在 LK PMM 之外申请 `stage_size + 4 KiB`（`stage_size = max(96 MiB, align_up(dl_size, 4 KiB))`），再通过 `vmm_alloc_physical` 映射到虚拟地址空间，拷贝镜像并把尾部补零。
   - 在 `[stage_va - 0x10]` 处镜像一份 32 字节 miniheap 头，防止原厂 `boot_linux_fdt` 退出时无条件调用 `free()` 触发异常。
2. **裸 `boot.img` 自动补齐最小 AVB 尾**
   - 如果下载的是已经带 `AVBf` 尾的原厂镜像，槽区保持逐字节不动。
   - 如果下载的是没有 AVB 尾的裸 `boot.img` 且 `dl_size <= stage_size - 0x2000`，槽区会在 `stage_size - 0x2000` 自动合成最小无签名 `AVB0` 头与 `AvbHashDescriptor`，并在 `stage_size - 0x40` 写出 64 字节 `AVBf` 尾，让原厂 libavb 流程顺利通过；对超大裸镜像则绝不覆写载荷。
3. **块设备与 AVB 预加载重定向**
   - 把 `boot_a` / `boot_b` / `boot` 的 `bdev->read`（`+0x68`）与 `read_block`（`+0x70`）重定向到 `ram_bdev_read`（读取上界按 `stage_size` 计算，确保 libavb 可以读到补零尾部及自动合成的 `AVB0`/`AVBf`）。
   - 同时挂接 `AvbOps->get_preloaded_partition`（`+0x20`），让 `avb_slot_verify` 对 `boot*` 直接命中暂存区而跳过 `avb_malloc(96 MiB)`，把 LK 堆留给 `vendor_boot_a`。
   - 槽区返回 `1` 后，镜区直接尾跳原厂 `cmd_continue`，原汁原味地走完原厂 `vendor_boot`、DTBO、bootconfig、命令行与 `boot_linux_fdt` 流程，闪存中的 `boot_a` / `boot_b` 一字节都不会被改写。

> [!NOTE]
> `slot_c/src/slot_universal.c` 中的 `handle_fastboot_boot()` 是供二次开发参考的最小骨架（仅校验魔数并通过 `api->memalign` 拷贝），**不包含**上述完整的 `mblock` / `AvbOps` / `bdev->read` / 自动 AVB 尾重定向逻辑。

---

## 2. 可选 PE/COFF `.efi` 交棒（`EFI1` Mailbox）

除了 `boot.img`，`fastboot boot` 也支持直接传入 PE/COFF `.efi` 载荷（魔数 `"MZ"` = `0x5A4D`）：

1. 槽区把 `.efi` 拷贝到独立物理内存区域。
2. 在物理地址 `0x8F000000` 写入一个 24 字节的一次性 `EFI1` mailbox 结构：

```c
typedef struct {
    uint32_t magic;    /* 0x31494645 ("EFI1") */
    uint32_t version;  /* 1 */
    uint64_t efi_pa;   /* 已暂存 .efi 的物理地址 */
    uint64_t efi_size; /* 已暂存 .efi 的字节长度 */
} Efi1Mailbox;
```

3. 槽区调用常驻 UEFI 启动器（`uefi_launch`）切入 UEFI。
4. UEFI BDS 在 `PlatformBootManagerAfterConsole()` 之后检查 `PA 0x8F000000`，读出地址和大小后立即把 `magic` 清零（避免下次误触发），随后调用 `gBS->LoadImage()` 与 `gBS->StartImage()` 运行该 `.efi` 程序。

---

## 2.5 机型变体：xaga（MT6895，已真机验证）

小米 xaga（Redmi Note 11T Pro）的 LK2 走 `mt_boot → boot_linux_fdt` 链路，没有
UEFI 栈，所以上面「自动合成 AVB 尾 + 重定向 `bdev->read` + `EFI1` 交棒」的整套
绕行方案在该机型上不适用。xaga 版只做最小改造：

- 镜区 `core/mirror_xaga.py` 注册 `boot` 命令转发桩（`core/fbui_xaga.py` 的槽
  模块处理事件 5，`xaga` 槽区后端）。
- 槽模块把下载好的镜像拷进 `memalign` 的大块暂存并**尾部补零**到整个 `boot_a`
  分区大小（libavb `load_full_partition()` 要求的长度就是分区大小）。
- 把定位好的回调写入 **`AvbOps->get_preloaded_partition`**（`avb_hal.c` 的静态
  `AvbOps ops` + 0x20，原厂为 NULL），其余分区自动回落读闪存。
- 本机一直处于 Orange-State（开放）启动态，`boot_vfy_policy()` 为 0 时
  `avb_slot_verify` 的校验错误已被容忍，因此自定义 `boot.img` 不必合 AVB 尾。
- `PE/COFF .efi` 分支在 xaga 上**不存在**（镜像里没有 UEFI 加载器）。

阶段进度面包屑：槽模块把 `{u32 'XGB1', u32 id, u64 value}` 写到工作槽
`@0x780000`（id 1/2/3/4/5 = 进入/算暂存大小/分配完成/拷贝补零完成/已安装，6 =
`preload` 被调用，0x11..0x13 = 被拒原因），崩溃后可直接从 Android 或 fastboot
读出来定位停在哪一步，不依赖停写 / 绕回的 `expdb`。

---

## 3. 用法与验证

### 基本用法

确保设备处于原生 bootloader fastboot（**不是** `fastbootd`），且工作槽已启用 LK-Forge 镜区与槽区：

```bash
# 临时从内存启动内核或 Recovery 镜像（不改写 boot_a / boot_b）
fastboot boot /path/to/boot.img

# 临时从内存启动 PE/COFF .efi 载荷（需已部署 UEFI 槽）
fastboot boot /path/to/app.efi
```

> 建议在调试新内核前先清一次 `expdb`（`fastboot erase expdb`）；若内核早期崩溃并回到 fastboot，直接运行 `python scripts/diag_expdb.py --serial <SERIAL>` 即可拉取崩溃现场日志。

### 离线仿真与真机验证

- **离线 Unicorn 单元测试**（零设备即可在电脑运行）：
  - `python verify/emu_fbboot.py`：验证 `"boot"` 命令注册、非法参数失败闭合，以及转发过程不破坏 `dputc_cb`。
  - `python verify/emu_fbboot_avb.py`：验证 8 组端到端用例（仅 1 次 32 B 垫片堆分配、`mblock_alloc` + `vmm_alloc_physical` 暂存、`AvbOps->get_preloaded_partition` 命中与负控制、UAF 防护、OOM 失败闭合、裸镜像自动合成 `AVB0`/`AVBf` 与 `stage_size` 上界、已有 `AVBf` 逐字节保留、超大裸镜像保护）。
- **真机表现**：
  - 参考机型 **iQOO Z8**：原厂带 AVB 尾的镜像与无签名裸 `boot.img` 均可通过 `fastboot boot` 正常引导进系统，且实测 `boot_a` 分区零刷写。
  - **小米 xaga**（2.5 节变体）：`fastboot boot` 一个改过内核 cmdline 的 64 MiB `boot.img` 能正常进 Android，`/proc/cmdline` 里能看到只有 RAM 镜像才带的标记，`boot_a`/`boot_b` 的 sha256 前后一致（零刷写）。

槽位策略与设备移植步骤请参阅 [**上手与新机型移植手册**](./PORTING_zh-CN.md)。

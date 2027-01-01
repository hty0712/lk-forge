# LK-Forge 能力清单与模块化移植索引（点菜手册）

**语言 / Language:** 简体中文 | [English](./CAPABILITIES.md)

本手册把 **LK-Forge** 的所有能力按依赖关系拆分为 **L0 → L3 四个层级**，方便准备把 LK-Forge 移植到新机型（包括 vivo / iQOO、OPPO / 真我 / 一加、小米 / Redmi 及通用 MediaTek LK1 / LK2 设备）的开发者像翻目录书一样**按需点菜、逐层点亮**，不必一开始就照搬整套参考机配方。

> [!TIP]
> **不知道从哪里下手？先选你的目标套餐：**
> - **最小保命套餐（L0 + L1）**：只上强制 Fastboot 门、兜底槽防误刷写守卫、`POLICY` 开关与 `expdb` 取证，不改屏幕 UI，最适合新厂/新平台首日点亮。
> - **内核 / UEFI 调试套餐（L0 + L1 + L2）**：在底座上增加免刷机 RAM `fastboot boot`（自动补 AVB 尾）与 `EFI1` 一键 UEFI 交棒。
> - **完整旗舰体验套餐（L0 + L1 + L2 + L3）**：点亮 Classic ABL 与 Deep Space Aurora 双主题、60 FPS 局部微动画与 Push/Pop 翻页、60 秒 AMOLED 防烧屏（AOD）及主题底部 USB 刷机状态栏。

---

## 1. 能力总览矩阵（L0 → L3）

| 层级 | 能力模块 | 作用 | 依赖的原厂 LK 前提 | 能否裁剪 / 降级 | ARM64 | ARMv7 | 入口文档 / 源码 |
|---|---|---|---|---|---|---|---|
| **L0** | **两区加载器（Mirror + SLTX）** | 原厂镜像只打极简镜区壳，业务逻辑独立放尾部槽区并热更新 | 分区尾部可用槽空间 + `bio_open` / `bio_read` + RWX/RX 装载页 | **必选底座** | 已验证 | 已验证 | [运作原理](./HOW-IT-WORKS_zh-CN.md) · `core/slotfmt.py` |
| **L0** | **强制 Fastboot 门** | 兜底进入 Fastboot 的硬件门，红线永不撤销 | 早启按键检测或 Fastboot 入口钩子 | **必选安全红线** | 已验证 | 已验证 | [移植手册](./PORTING_zh-CN.md) |
| **L0** | **兜底槽写守卫（`CAP_WRITE_GUARD`）** | 按 `POLICY` 拦截对兜底槽与 `preloader*` 的 `flash` / `erase` | `fastboot flash` / `erase` 命令包装点 + `POLICY` 页 | 可按开关位放行，强烈建议默认启用 | 已验证 | 已验证 | `core/policy.py` · `verify/emu_write_guard.py` |
| **L0** | **`POLICY` 32 B 开关页** | 带魔数与 IEEE CRC32 的持久化功能开关与一次性 `boot_ticket` | 工作槽固定偏移（A64 默认 `0x7F0000`，Y7s `0x4FC000`） | **必选底座**（校验失败自动 fail-closed） | 已验证 | 已验证 | `core/policy.py` · `slot_c/include/lk_l1_api.h` |
| **L1** | **`oem stg1` 热加载与内存回读** | 无需重刷整个 LK 即可更新槽区，并支持严格 `0x` 十六进制 `fetch:` 回读 | `fastboot_register` + 下载缓冲指针 | 可选（也可通过专用槽区脚本写分区） | 已验证 | 已验证 | `scripts/slot_ctl.py` · `verify/test_fetch_strict_0x.py` |
| **L1** | **遥控诊断（`EVT_REMOTE_CMD`）** | `PING` / `STATUS` / A/B 槽重试计数复位 / `expdb` 64 B 分页拉取 | `L1ApiTable` 块设备读 + `fastboot_info` | **逐项独立**：非 A/B 设备可跳过 A/B 复位 | 已验证 | 已验证 | `scripts/forge_remote.py` · `scripts/diag_expdb.py` |
| **L1** | **AEE Panic 接管** | 早期异常/崩溃进入诊断 Fastboot 并保留 `expdb` 2 MiB 环形缓冲 | MTK `expdb` 分区与 AEE 入口 | 可选（无 `expdb` 机型可跳过） | 已验证 | 已验证 | `scripts/diag_expdb.py` |
| **L2** | **RAM `fastboot boot` + 自动 AVB 尾** | 免刷写 `boot` 分区直接从内存启动内核/Recovery，自动为裸镜像补 AVB0/AVBf 尾 | `mblock_alloc` / `vmm_alloc_physical` 或等价大块内存 + `AvbOps` / Linux 引导链 | 可选，不影响 L0/L1 | 已验证 | 已验证 | [RAM `fastboot boot` 指南](./FASTBOOT-BOOT_zh-CN.md) |
| **L2** | **`EFI1` 邮箱一键 UEFI 交棒** | 从菜单或 `fastboot boot` 校验并链式跳转 PE/COFF `.efi` 载荷 | 4 KiB 对齐内存 + 目标平台 UEFI 入口约定 | 可选（无 UEFI 镜像可直接跳过） | 已验证 | 骨架就绪 | [RAM `fastboot boot` 指南](./FASTBOOT-BOOT_zh-CN.md) |
| **L2** | **早启智能门 / `boot_ticket` / Orange 跳过** | 按一键策略选择进菜单或直通系统、一次性自动启动票据、跳过 Orange 警示 | `boot_linux_from_storage` 前钩子 + 告警延时点 | 可选（各子项均受 `POLICY` 位独立控制） | 已验证 | 已验证 | `core/arm32_mirror.py` · `verify/emu_arm32_y7s.py` |
| **L3** | **Classic ABL 经典菜单** | 纯 ASCII 高对比度菜单 + Boot Config 实时开关表，零外部资源依赖 | 帧缓冲地址 + 分辨率/步幅 + `mt_disp_update` + 音量/电源键 | 可选（无外部资源时首选） | 已验证 | 已验证 | `slot_c/include/abl_fbui.h` |
| **L3** | **Deep Space Aurora 现代主题** | 暗色极光卡片界面、AMBA v2 矢量字形与图标资产包、主题内实时切换 | L3 基础显示 + 资产包存放分区/偏移（如 `lk2` 或尾部资产区） | 可选（缺资产包自动回退 Classic ABL） | 已验证 | 已验证 | `slot_c/include/ambient_fbui.h` |
| **L3** | **60 FPS 局部微动画与 Push/Pop 翻页** | 焦点胶囊滑移、弹窗缩放与蓝↔琥珀渐变、iOS 开关滑动、页面水平 Push/Pop | L3 显示 + `current_time()` 毫秒时钟 + 局部 `disp_update` | 可选（时钟冻结或 OOM 时自动降级直绘） | `slot_c` 已验证 | 已验证 | `slot_c/include/ambient_fbui.h` |
| **L3** | **60 秒 AMOLED 防烧屏（AOD）** | 空闲 50 秒提示、60 秒后切超低亮漂移时钟屏保，按键或 USB 活动即时唤醒 | `current_time()` 毫秒时钟 + `POLICY_FLAG_AOD_DISABLE` 开关 | 可选（LCD 屏幕或关闭开关位即可禁用；xaga 为 LCD → 不适用） | `slot_c` 已验证 | 已验证 | `slot_c/include/ambient_fbui.h` |
| **L3** | **主题底部 USB / 刷机状态栏（`EVT_USB_STATUS`）** | 屏蔽原厂 `video_printf` 刷屏花字，底部 4 状态进度条实时显示下载/刷写/擦除/拦截 | 镜区在 `download`/`flash`/`erase` 回调 `EVT_USB_STATUS (8)` | 可选（不接事件 8 则静默不显示） | 已验证 | 已验证 | `slot_c/include/lk_l1_api.h` |

> [!NOTE]
> **ARM64 槽区路线说明**：`slot_c/` 的单源纯 C11 槽区已经能同时编译 ARM64（约 57 KiB）和 ARMv7（约 65 KiB），包含完整的 L3 60 FPS 动画与 Push/Pop。当前参考机 iQOO Z8 的默认构建脚本仍沿用早期 Python 汇编生成的槽区（`core/fbui_ambient_parts/`，已含 USB 状态栏，尚未迁移 60 FPS 动画）；新机型移植推荐优先基于 `slot_c/` 走 C 语言槽区。

---

## 2. 按层逐项点亮指南（核心模块速查）

### L0：保命底座（新机第一阶段目标）

1. **槽位策略与防误刷（`[slot_policy]` + `CAP_WRITE_GUARD`）**
   - **目标**：先在 `device.toml` 声明工作槽与兜底槽（A/B 默认 `work=lk_a`、`fallback=lk_b`；非 A/B 如 vivo Y7s 使用 `lk` 作工作槽、`lk2` 保留原厂或只读资产且永不破坏兜底启动链）。
   - **关键点**：`CAP_WRITE_GUARD` 必须在任何 `flash:` / `erase:` 写入前 fail-closed 拦截兜底槽和 `preloader*`；当 `POLICY` 页损坏、全零或 I/O 报错时一律按「保护开启」处理。
2. **26 项冻结 ABI（`L1ApiTable`）**
   - **目标**：镜区只负责从原厂 LK 解析最多 26 个基础函数指针（如 `bio_open/read/write`、`fastboot_info/okay/fail`、`mt_disp_update`、`mtk_detect_key`、`current_time`、`memalign/free`）并填进 `L1ApiTable`。
   - **好处**：一旦这 26 个函数指针接通，上层 `slot_c/` 的所有业务逻辑（L1/L2/L3）无需硬编码任何原厂地址即可直接编译运行。详见 [**跨架构 C 槽区开发指南**](./SLOT-C-GUIDE_zh-CN.md)。

### L1：远程控制与取证（第二阶段目标）

- **标准事件**：`EVT_LEGACY_STG1 (0)`、`EVT_REMOTE_CMD (7)`。
- **裁剪提示**：如果目标设备是**非 A/B 分区**（没有 `misc@0x800` 的 `BCAB` 槽位控制块），直接跳过 `REMOTE_CMD_RESET_AB_RETRY (2)`，保留 `PING (1)`、`STATUS (3)` 与 `EXPDB (>=0x100)` 即可。
- **验证入口**：`python verify/test_fetch_strict_0x.py`、`python scripts/diag_expdb.py --help`。

### L2：RAM `fastboot boot` 与 UEFI 交棒（第三阶段目标）

- **标准事件**：`EVT_FASTBOOT_BOOT (5)`、`EVT_ISSUE_TICKET (6)`、`EVT_BOOT_BANNER (4)`。
- **裁剪提示**：
  - 若目标厂商 LK 已经把 `fastboot boot` 删除或阉割，优先通过 `fastboot_register("boot", ...)` 注册并转交 `EVT_FASTBOOT_BOOT`；
  - 若目标机内存分配器不是 `mblock_alloc` + `vmm_alloc_physical`（例如老 MTK LK1 只有线性堆或固定下载区），改用目标平台对应的物理内存保留接口即可，AVB0/AVBf 尾合成逻辑与上层协议完全通用。
  - 若目标机本来就在 Orange-State（开放）启动态下启动、`boot_vfy_policy()` 为 0，则**不需要合成 AVB 尾**：像 xaga 那样只把暂存缓冲挂到 `AvbOps->get_preloaded_partition`（静态 `AvbOps` + 0x20，原厂为 NULL），其余分区自动回落读闪存，原厂 `load_vfy_boot → boot_linux_fdt` 链照常跑完（详见 [RAM `fastboot boot` 指南](./FASTBOOT-BOOT_zh-CN.md) 2.5 节）。
- **验证入口**：`python verify/emu_fbboot.py`、`python verify/emu_fbboot_avb.py`；原理见 [**RAM `fastboot boot` 与 UEFI 交棒**](./FASTBOOT-BOOT_zh-CN.md)。

### L3：双主题 UI、60 FPS 微动画与实时 USB 状态栏（第四阶段目标）

- **标准事件**：`EVT_EARLY_INIT (1)`、`EVT_FASTBOOT_LOGO (2)`、`EVT_FASTBOOT_TICK (3)`、`EVT_USB_STATUS (8)`。
- **渐进点亮顺序**：
  1. 先不放任何外部资源包，只接帧缓冲地址、按键和 `mt_disp_update` → 立刻得到 **Classic ABL** 菜单与 Boot Config 开关表；
  2. 再把 AMBA v2 资产包放进只读资产区并在 `SlotUiExt` 中给出偏移 → 启用 **Deep Space Aurora** 主题 + **60 FPS 微动画与 Push/Pop 翻页** + **60 秒 AOD 防烧屏**；
  3. 最后在镜区的 `download` / `flash` / `erase` 包装器里上报 `EVT_USB_STATUS (8)` 并动态静音原厂 `video_printf` → 启用**主题底部 USB 刷机状态栏**。
- **硬件适配注意点**：
  - 如果目标机 `mt_disp_update(x, y, w, h)` 不支持局部脏矩形（或硬件刷新要求 16/32 像素对齐），可在镜区适配层把参数回退到全屏刷新；
  - 若目标机 ARMv7 启用了严格对齐（`SCTLR.A=1`），**所有动态补丁和槽区代码都必须满足自然对齐**（编译期加 `-mno-unaligned-access`，动态 Thumb-2 补丁使用 `ldrh`/`strh` 并在 32 B 缓存行对齐后调用 `arch_sync_cache_range`）。

---

## 3. 跨厂商 MediaTek LK 常见差异速查（OPPO / 真我 / 一加 / 小米 / vivo）

不同 OEM 对 MediaTek LK1 / LK2 的魔改主要集中在以下 6 处。移植到非 vivo 机型时，建议先对照本表做一遍快速体检：

| 差异维度 | vivo / iQOO（当前参考机） | OPPO / 真我 / 一加（OPLUS 系） | 小米 / Redmi 及通用 MTK | 移植应对建议 |
|---|---|---|---|---|
| **LK 世代与架构** | Z8 为 ARM64 LK2；Y7s 为 ARMv7 LK1 | 新机多为 ARM64 LK2，部分老机为 ARMv7 LK1 | 新机 ARM64 LK2（已验 xaga：MT6895 ARM64 LK2）；老机 ARMv7 LK1 | 先用 `port_wizard.py scan` 确认架构与符号；LK1/ARMv7 走 `core/arm32_mirror.py` + `slot_c/` 模式 |
| **槽位与分区结构** | Z8 为 A/B（`lk_a`/`lk_b`）；Y7s 为非 A/B（`lk`/`lk2`） | 存在 A/B 与非 A/B 混用，且常见 `oplusreserve*` / UFS 写保护策略 | 多数新机 A/B，老机非 A/B | 必须先实测只读分区列表与回落槽，绝不假设 `lk_a`/`lk_b` 命名一致 |
| **Preloader 验签策略** | 视机型需 CERT2 hash-override 或原厂重签策略 | 部分机型对镜像头/校验块有额外 OEM 校验 | 视机型启用 MTK Verified Boot / CERT2 | 先看 [**设备兼容性判断指南**](./COMPATIBILITY_zh-CN.md)，确认能引导最小修改镜像再做功能移植 |
| **Fastboot 命令表与下载区** | 标准 `fastboot_register` + 下载缓冲 | 部分版本对命令权限、下载缓冲地址或 `flash` 钩子位置做了 OEM 封装 | 接近 MTK 原生，偶有小米自定义 OEM 命令；xaga 无 `fastboot boot`、无 UEFI 栈，下载缓冲走 `mblock_alloc` | 先只接 L0 写守卫 + `PING` 验证命令注册，再接 `EVT_USB_STATUS` |
| **显示刷新（FB / DSI）** | 支持 `mt_disp_update` 局部刷新（ARGB8888 / BGRA） | 步幅（stride）与像素格式可能与屏宽不同（如 1088 对齐或 RGB565/RGBA） | 部分低端屏或双屏机型 stride 特殊 | 先在 `SlotUiExt` 准确填写真实 `fb_stride` 与像素字节序，再点亮 L3 |
| **崩溃日志与取证分区** | `expdb` 尾部 2 MiB 环形缓冲 | `expdb` 大小或偏移可能因平台变化，部分机型另有 OEM 日志分区 | 标准 MTK `expdb` 居多 | 先实测 `expdb` 分区总大小并配置 `SLOT_EXPDB_RING_OFF` |

> [!IMPORTANT]
> 遇到上述之外的厂商特殊机制（例如特定 SoC 的 OPLUS UFS 写保护、特殊 `fastboot` 结构体或新的 LK2 变体）时，欢迎在公开仓提交 **Vendor LK Quirk** 报告或参与 **Discussions**，我们会把已验证的避坑经验持续沉淀回本表。

---

## 4. 版本同步、ABI 承诺与社区协作方式

1. **ABI 稳定性承诺**：
   - `L1ApiTable`（26 项）与 `UiState`（64 B）保持向后兼容；新增可选平台能力一律通过 `L1ApiExtV2`（魔数 `LEX2`）或新增事件 ID 扩展，不会破坏既有移植机型的镜区。
   - 公开仓每次发布 [**GitHub Release**](https://github.com/MengWanYu/lk-forge/releases) 时，Release Notes 都会单独标注 **`Porting & ABI Impact`**：明确告知移植者「只需热更 SLTX 即可升级」还是「需要同步重编镜区」。
2. **如何及时获取更新与反馈移植进展**：
   - **订阅更新**：在公开仓右上角点击 **Watch → Custom → Releases**，新版本发布会自动推送通知，也可随时查阅根目录 [`CHANGELOG.md`](../CHANGELOG.md)。
   - **提报新机适配或厂商差异**：使用仓库自带的 **Device Bring-up** 或 **Vendor LK Quirk** Issue 模板（切勿上传原厂镜像或个人设备串号）。
   - **贡献机型 Profile**：新增目标机只需提交不含原厂二进制的声明式 TOML profile，见 [**上手与新机型移植手册**](./PORTING_zh-CN.md)。

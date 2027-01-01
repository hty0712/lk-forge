# 我的设备能使用 LK-Forge 吗？

**语言 / Language:** 简体中文 | [English](./COMPATIBILITY.md)

在动手提取镜像或配置环境之前，建议先花几分钟确认你的设备是否满足前提条件。LK-Forge 面向底层引导程序，诚实评估硬件与固件边界能帮你省下大量试错时间，也能避免不必要的变砖风险。

> [!CAUTION]
> 修改 `lk` 引导镜像属于高风险操作。如果 Preloader 拒绝启动修改后的镜像，且设备没有完好的兜底槽或可靠的底层救砖途径，设备可能无法开机。开始前请务必备份原厂镜像。

## 快速自检清单

满足下面四项条件，你的设备就适合尝试移植 LK-Forge：

1. **SoC 与引导程序**：搭载 MediaTek 芯片，启动链为 **Preloader -> Little Kernel (LK) -> Linux / Fastboot**。
2. **镜像引导策略**：设备的 Preloader 能够启动你修改（或重签）后的 `lk` 镜像。
3. **安全兜底路径**：设备具备双 A/B `lk` 分区（可留出一个原厂未改动的兜底槽），或你已经验证过可靠的底层恢复手段。
4. **原厂镜像在手**：你能拿到与当前固件版本严格一致的、未经修改的原厂 `lk.img`。

下面逐条展开说明。

---

## 1. 架构与芯片支持范围

LK-Forge 仅面向 **MediaTek Little Kernel（LK）** 平台，不支持高通（ABL/XBL）、三星 Exynos、海思 Kirin 或紫光展锐等其他厂商的引导程序。

在 MediaTek 设备内部，64 位与 32 位支持程度有所不同：

| 架构 | 镜区构建与移植向导 | 跨架构 C 槽区（`slot_c/`） | 说明 |
|---|---|---|---|
| **ARM64（64 位 LK2）** | 完整支持 | 完整支持 | `port_wizard.py`、`build/orchestrate.py` 与双主题开机菜单均针对 ARM64 设计 |
| **ARMv7（32 位老机型）** | 需手工适配 | 完整支持 | 可用 `slot_c/` 编写与仿真跨架构 C 模块，并支持小分区解耦存放，但镜区挂接不走一键向导 |

如果你不确定手头原厂 `lk.img` 是 64 位还是 32 位，跑一遍 `python scripts/port_wizard.py init` 会自动识别镜像容器与架构。

---

## 2. Preloader 启动链与镜像签名校验

MediaTek 设备的上电顺序是：

```text
BootROM -> Preloader (BL2) -> Little Kernel (LK) -> Linux / Fastboot
```

关键点在于：**LK 本身由 Preloader 加载并校验**。很多量产设备的 Preloader 在跳转进 LK 之前，会对 `lk` 分区执行严格的镜像签名校验（例如 MTK CERT2 证书链、AVB 校验或厂商自定义引导策略）。

因此，刷入修改后的 `lk` 镜像前，你必须先弄清设备属于以下哪一种情况：

- **情况 A：当前引导策略允许启动未签名或自签名的 `lk` 镜像** — 离线构建出的镜区镜像可直接刷入工作槽验证。
- **情况 B：Preloader 强制要求特定格式重签** — 你需要在本地准备好与目标设备匹配的签名工具链（例如通过 `.env.local` 配置 `LK_FORGE_MTKSIGN` 进行重签），否则修改后的镜像会被 Preloader 直接拒绝。
- **情况 C：Preloader 严格拒启任何修改后的 `lk` 镜像，且没有任何重签或绕过校验的合法途径** — **当前设备无法使用 LK-Forge**，请不要强行刷写。

> [!NOTE]
> LK-Forge 自身只负责离线构建与校验镜区和槽区，**不包含、也不提供**绕过厂商硬件熔丝或破解设备加密签名的能力。

---

## 3. 为什么双 A/B 槽是保命前提

绝大多数现代 ARM64 MediaTek 设备都带有双槽分区：`lk_a` 与 `lk_b`。LK-Forge 要求每位移植者在配置里明确划定两个角色：

- **工作槽（`work`，默认推荐 `lk_a`）**：唯一允许写入 LK-Forge 镜区与槽区载荷的分区。
- **兜底槽（`fallback`，默认推荐 `lk_b`）**：始终保持原厂未改动，**永不刷写**。

这么做的原因很实在：哪怕工作槽上的某个钩子写偏、启动异常或触发看门狗复位，你依然可以切回原厂未动过的兜底槽，稳定进入原生 bootloader `fastboot` 重新刷回镜像或拉取崩溃日志。

- **绝对红线**：永不刷写兜底槽，永不触碰 `preloader`（包括 `preloader_a` / `preloader_b`）。
- **单槽（非 A/B）设备提示**：如果你的老设备只有一个 `lk` 分区，一旦修改后的镜像启动失败，就无法靠切槽自救。动手前请先确认你手里已有在真机上跑通过的底层恢复方式（例如硬件下载模式与对应的原厂刷机包）。

---

## 4. 现成机型 vs. 移植新机

已真机验证的机型（能力边界以表为准，未列出的模块请当“待适配”看）：

| 机型 | 平台 / LK | Profile | 已验证能力 |
|---|---|---|---|
| **iQOO Z8** | MT6896 · ARM64 LK2 · A/B | `profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml` | L0–L3 全套：写守卫、`oem stg1` + SLTX、`fetch:` 回读、Classic ABL / Deep Space Aurora 槽区、RAM `fastboot boot`、`.efi` UEFI 交棒 |
| **小米 xaga**（Redmi Note 11T Pro） | MT6895 · ARM64 LK2 · A/B | `profiles/devices/xiaomi/xaga/fw/fix12.toml` | 写守卫 + `expdb` 日志、**L0 强制 fastboot 门**（`mt_boot_init` 的 `get_boot_mode()` 决策点，fail-closed）、`oem stg1` + SLTX、`oem stg1 remote` 遥控诊断（PING / STATUS / UI_STATE / `expdb` 64 B 分页）、**panic 接管**（`_panic` → 打 fastboot 标记 + 软复位，不再空转等看门狗；现场留在 expdb）、**L2**：`EVT_ISSUE_TICKET` 票据签发（`fastboot reboot` 时给 `POLICY.boot_ticket` +1，配合强制门做“一次放行、异常即回 fastboot”）、Orange 警示屏 5 s → 0.3 s（按 `FLAG_SLOT_EXEC` 门控）、**L3 部分**：`FLAG_UI_CLASSIC` 主题切换（菜单与角标两套配色，`slot_ctl.py policy --ui classic|ambient`）、菜单选中项滑动高亮（6 帧 ≈ 96 ms，只滑框不动字，每帧一次 `disp_update`）；开机菜单 `fbui_xaga` 槽区（含 early/警示屏角标）、`fetch:` 回读、RAM `fastboot boot`（走 `AvbOps->get_preloaded_partition`）；**无 UEFI 栈，不支持 `.efi` 交棒** |

> xaga 的原厂 LK 走 `mt_boot → boot_linux_fdt`，镜像里没有 UEFI 加载器；它的 RAM
> `fastboot boot` 也不需要合成 AVB 尾（机器处于 Orange-State 启动态时校验错误已被容忍）。
> xaga 的 L3 现状（有实测支撑）：面板是 LCD → **AOD 防烧屏不适用**；`mt_disp_update` 忽略 (x,y,w,h) 入参、每次都整帧提交（无反汇编可用的 ROI 全局：它读的 `0x51020410` 是 fb 基址，所谓 ROI 那 4 个字只是 debug dump 四字），**实测 2.2 ms/帧**（50 次 110 ms，探针写 `lk_a@0x783000`）→ 60 FPS 动效在预算内；已落地的是 `FLAG_UI_CLASSIC` 主题切换与**菜单选中项滑动高亮**：改选时高亮框按 6 帧滑到新行（`current_time()` 定拍 16 ms/帧 = 一个 60 Hz 刷新周期，≈ 96 ms；每帧 2.2 ms → 7 次 `disp_update`），每帧先擦上一帧框、重画被跨越的行、把框画上、再把这几行文字盖回框之上——**文字全程不动，只有框在动**（第一版让白字跟着框走，8 帧把白字拖出一串残影，真机可见，已废弃）；索引非法/无时钟回退单次重绘。动效由 `verify/emu_fbui_xaga.py` 逐帧像素探针验证（含三条负控制）；**真机按键实测通过**：滑动可见、文字不动、无残影（带字横移的第一版在真机上报出文字重影，已废弃）。槽区已上机冷启动载入、`fetch lk_a` 回读与本地构建逐字节一致。`slot_c/` 的 ARM64 槽区 58008 B（SLTX 58040 B < 64 KiB 上限）、26 项 `L1ApiTable` 与 xaga 表逐槽一致，可作为后续 Aurora 资产包/动效的备选路线，但还差三处适配：`api->key_pressed` 在 xaga 是 `detect_key(键位索引)`（Z8/Y7s 是键码）、`video_ctx`/`pwr_seq_ptr` 为 0 需容忍、`SlotUiExt`（`LXE3`，带资产包偏移/机型串）目前只有 ARMv7 镜像会传。
> xaga 的票据与警示延时都受 `POLICY` 门控：`fastboot reboot` 走的是 `cmd_reboot`，钩子在那里派发 `EVT_ISSUE_TICKET(6)`，槽区读-验-加-写 `POLICY@0x7F0000`（自带的 IEEE CRC32，坏页/短写一律拒写）；警示屏两块（state==2 与 1/3）的 `bl spin(5000000)` 都被同一个钩子接管，`FLAG_SLOT_EXEC` 置位才降到 0.3 s，否则照原样等 5 s。实测 `fastboot reboot` → adb 可见：0.3 s 档 22~23 s，5 s 档 26~27 s（三轮 A/B）。
> xaga 的 panic 接管挂在 `_panic()` 末尾那次 `bl platform_halt(HALT, SW_PANIC)`：改成写
> `NONRST2_BOOT_BOOTLOADER` 标记再 `platform_halt(REBOOT, SW_RESET)` —— 原厂在 `mt_boot_entry()`
> 调过 `mtk_wdt_config(0)` 后 panic 会关中断空转、没有看门狗，机器只能长按电源恢复；接管后立刻复位
> 且下次开机就是诊断 fastboot，`platform_halt` 的回调链顺手把 ring 落进 expdb 保住 panic 现场。
> xaga 的强制 fastboot 门挂在 `mt_boot_init` 里 `bl get_boot_mode` 的调用点：异常复位
> （`platform_get_boot_reason()` 3/9/10/33，或 4 且 `exp_type`/`wdt_status` 非零）直接落
> fastboot；否则只有 `POLICY` 里 `boot_ticket > 0` 或置了 `FLAG_AUTO_BOOT`(bit1) 才放行去
> 系统，其余一律落 fastboot。原厂的 META/FACTORY/RECOVERY/KPOC 与开机菜单选择（非 0
> `boot_mode`）永不被覆盖；xaga 没有 Z8 的 `BCAB` `misc` 通道，所以 `AUTO_BOOT` 是永久
> 放行、没有重试计数，要防启动环就用一次性 `boot_ticket`。
> 同一份代码在不同机型上的能力可以不同，请按表判断，切勿把 Z8 的产物或功能预期直接套到别的机子上。

- **其他 MediaTek ARM64 机型**：需要使用内置移植向导，结合你自己的原厂镜像逐步定位符号和空洞。

> [!CAUTION]
> **切勿跨机型或跨固件版本混刷镜像。** 即便是同一台手机的不同 OTA 版本，原厂 LK 内部的函数偏移和空洞位置也可能完全不同。构建器在构建前会核对原厂镜像的 SHA-256，不匹配会直接拒绝生成。

---

## 5. 动手前需要准备什么

在进入移植流程之前，请先准备好以下材料与工具：

- **纯原厂 `lk.img` 备份**：与当前设备固件严格对应，先在电脑上留一份只读副本。
- **可用的原生 `fastboot` 连接**：安装 Android Platform-Tools，并确认设备在原生 bootloader 界面（**不是**用户态 `fastbootd`）能被主机识别。
- **Python 3.11+ 环境**：用于运行离线构建器、配置体检与 Unicorn CPU 仿真（通过 `pip install -r requirements.txt` 安装依赖）。
- **反汇编工具（移植新机或新固件版本时）**：**IDA Pro** 或 **Ghidra**，用于人工复核候选函数地址与空洞可执行性。
- **（可选）LLVM 工具链**：如果你计划用纯 C 编写自定义槽区模块（`slot_c/`），需要 `clang`、`lld` 与 `llvm-objcopy`。

## 下一步

- 想先搞懂 LK-Forge 的两区结构为什么这样设计：阅读 [**运作原理**](./HOW-IT-WORKS_zh-CN.md)。
- 设备符合条件、准备动手跑离线构建或移植新机：前往 [**上手与新机型移植手册**](./PORTING_zh-CN.md)。

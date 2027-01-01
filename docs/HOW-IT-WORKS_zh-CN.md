# 运作原理：MediaTek LK 与两区模块化架构

**语言 / Language:** 简体中文 | [English](./HOW-IT-WORKS.md)

在动手修改原厂引导程序之前，先弄清楚 MediaTek 设备是如何开机的，以及为什么 LK-Forge 要把改动拆成“只读镜区 + 热插拔槽区”两层结构。

---

## 1. 原厂 MediaTek 启动链

在典型的 MediaTek ARM64 设备上，上电后的引导顺序非常线性：

```mermaid
flowchart TD
  BROM["BootROM"] --> PL["Preloader / BL2"]
  PL --> LK["原厂 Little Kernel (LK)"]
  LK --> HW["存储与显示初始化<br/>(ufs_init / disp_sw_init / drv_video_init)"]
  HW --> LOGO["绘制原厂开机 Logo"]
  LOGO --> MODE{"进入 Fastboot 模式？"}
  MODE -- "否" --> LINUX["从闪存加载 boot / vendor_boot<br/>(boot_linux_from_storage)"]
  MODE -- "是" --> FB["原厂文本 Fastboot 循环"]
```

原厂 LK 的设计目标是尽快把系统拉起来，或者在救援时响应少量 USB 命令。因此它通常有几个明显局限：

- **没有交互式开机菜单**：Fastboot 往往只显示几行静态文字，无法在设备上切换引导选项、查看实时启动日志或链式启动 UEFI。
- **缺少免刷机 `fastboot boot`**：很多量产 MediaTek LK 移除了内存启动内核的能力，调试内核或 Recovery 往往要反复刷写闪存分区。
- **排障反馈有限**：开机早期或内核早期崩溃时，若没有趁手的日志拉取手段，很难判断卡死在哪一步。

---

## 2. 为什么不能一直在 LK 里“见缝插针”

最直觉的改法，是在原厂 LK 二进制里找几段全零的对齐空洞，把新功能直接写进去。功能只有一两个小补丁时，这招确实管用；但一旦你想做开机界面、点阵字体、实时日志转发或完整的 `fastboot boot` 内存重定向，这条路很快就会撞墙：

1. **空洞捉襟见肘**：原厂 LK 子容器里的可执行空白通常只有几百到几千字节，新功能之间很快就会互相抢空间。
2. **改一行就得重刷整包**：每次调一下菜单样式或修一个逻辑，都得重新编排整个 `lk` 镜像、重新计算签名、重新刷写并冷启动，迭代慢且风险高。
3. **难以跨机型复用**：硬塞进空洞的汇编往往高度绑定特定固件版本的函数偏移，换一台机型或升一次系统就几乎要推倒重来。

---

## 3. LK-Forge 的解法：两区模块化架构

反观闪存分区本身，现代 ARM64 MediaTek 设备的 `lk_a` / `lk_b` 分区往往有 16 MiB，而原厂 LK 镜像本身通常只占前面几 MiB，分区尾部留有大片空白空间。

LK-Forge 顺势把改动拆成职责清晰的**两层**：

| 层级 | 存放位置 | 更新频率 | 职责 |
|---|---|---|---|
| **第一区：只读镜区（Mirror）** | 工作槽前部（原厂 `lk` 镜像本体） | 一次适配、长期冻结 | 仅植入极少数钩子、26 项跨版本 L1 API 表与轻量级常驻槽区加载器 |
| **第二区：热插拔槽区（`SLTX` Slot）** | 工作槽尾部（ARM64 默认 `0x700000`，配置页 `POLICY` 在 `0x7F0000`） | 随时热更新，无需重刷或重签镜区 | 承载开机菜单、主题资源、诊断取证、`fastboot boot`、UEFI 交棒及自定义 C 模块 |

> [!NOTE]
> 在分区较小的 **ARMv7（32 位）** 老机型上，`lk` 分区通常只有 1–4 MiB。槽区加载器支持在配置中通过 `(slot_part, slot_off)` 把槽区解耦到其他空闲分区偏移，上层 C 模块代码无需改动。

### 两区启动时的协作流程

```mermaid
flowchart TD
  PL["Preloader / BL2"] --> MIRROR["LK-Forge 镜区"]
  MIRROR --> VINIT["钩子: drv_video_init 之后"]
  VINIT --> LOAD["槽区加载器<br/>校验 POLICY + SLTX 双 CRC32"]
  LOAD -- "关闭或校验失败" --> FALLBACK["安全回退原厂路径"]
  LOAD -- "校验通过" --> ARENA["映射独立 2 MiB RO+X 执行区<br/>+ 64 KiB 独占草稿 RAM"]
  ARENA --> E1["EVT_EARLY_INIT"]
  E1 --> GATE{"smart_fbgate<br/>异常复位 / 强制门判定"}
  GATE -- "正常开机" --> E4["EVT_BOOT_BANNER"] --> LINUX["原厂 boot_linux_fdt"]
  GATE -- "进入 Fastboot" --> E2["EVT_FASTBOOT_LOGO"]
  E2 --> LOOP["EVT_FASTBOOT_TICK<br/>按键轮询与双主题菜单"]
  LOOP --> CMD{"主机 USB 命令"}
  CMD -- "fastboot boot" --> E5["EVT_FASTBOOT_BOOT<br/>内存重定向 / UEFI 交棒"]
  CMD -- "fetch / expdb" --> DIAG["分区回读与崩溃日志取证"]
```

这套分工带来了三个实际好处：

1. **镜区极简且稳定**：镜区本身不包含复杂业务代码，只把关键开机节点抽象为 8 个标准事件（`EVT_*`），并通过冻结的 26 项 `L1ApiTable` 向槽区暴露显示、存储、按键、日志与内存分配原语。
2. **默认失败闭合（Fail-Closed）**：加载器先校验 32 字节 `POLICY` 页的魔数、版本和 CRC32，再校验 `SLTX` 包头与正文的双 CRC32。任何一项未启用或损坏，镜区都会安静地回退到原厂 LK 流程，不会把机器卡死在半路。
3. **异常自保与双槽兜底**：`smart_fbgate` 在开机进入 Linux 前检查复位原因与安全门状态（xaga 挂在 `mt_boot_init` 的 `get_boot_mode()` 决策点，语义一致：异常复位或 `POLICY` 无票据/未开 `AUTO_BOOT` 一律落 fastboot）；同时配合未改动的原厂兜底槽（默认推荐 `lk_b` 兜底、`lk_a` 工作），即便实验性改动失败也能回到原生 fastboot 拉取 `expdb` 取证并恢复。

---

## 4. 设备端界面预览

内置的常驻开机菜单提供两套可随时切换的主题：**Classic ABL**（极简工程风）与 **Deep Space Aurora**（深空极光现代界面）。

<table align="center">
  <tr>
    <td align="center">
      <img src="./assets/ui-classic-abl.png" alt="Classic ABL 经典界面" height="480" />
    </td>
    <td align="center">
      <img src="./assets/ui-ambient-aurora.png" alt="Deep Space Aurora 极光界面" height="480" />
    </td>
  </tr>
  <tr>
    <td align="center"><sub><strong>Classic ABL</strong>（真机帧缓冲）</sub></td>
    <td align="center"><sub><strong>Deep Space Aurora</strong>（极光主题）</sub></td>
  </tr>
</table>

| 功能区域 | 说明 |
|---|---|
| **交互式开机菜单** | 支持启动 Android、进入 Recovery、进入 FastbootD、链式启动 UEFI 及打开内置工具与设置；音量键移动光标，电源键确认。 |
| **设备与槽位状态** | 直接显示机型名称、SoC、当前活动槽（A/B）、剩余重试次数与复位原因。 |
| **实时启动日志** | 接管早启控制台输出并在屏幕下方滚动显示，不接串口线也能观察 LK 初始化状态。 |
| **引导开关（Boot Config）** | 可直接调整开机横幅、实时日志、写保护状态等 `POLICY` 标志，无需每次连电脑改配置。 |

---

## 下一步

- 确认你的机型能否使用 LK-Forge：阅读 [**设备兼容性判断指南**](./COMPATIBILITY_zh-CN.md)。
- 准备搭建环境、运行离线验证或移植一台新设备：前往 [**上手与新机型移植手册**](./PORTING_zh-CN.md)。
- 深入了解免刷机内存启动与 `.efi` 交棒：阅读 [**RAM `fastboot boot` 与 UEFI 交棒**](./FASTBOOT-BOOT_zh-CN.md)。
- 想用纯 C 编写自己的槽区模块：阅读 [**跨架构 C 槽区开发指南**](./SLOT-C-GUIDE_zh-CN.md)。

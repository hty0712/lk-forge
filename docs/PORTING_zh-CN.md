# 上手与新机型移植手册

**语言 / Language:** 简体中文 | [English](./PORTING.md)

本手册面向两类读者：想在电脑上快速体验离线构建与仿真的开发者，以及准备把 LK-Forge 移植到新一台 MediaTek 设备或新固件版本的移植者。

> [!IMPORTANT]
> 开始之前，请先阅读 [**设备兼容性判断指南**](./COMPATIBILITY_zh-CN.md)，确认你的设备满足 Preloader 镜像引导策略与双槽兜底前提；如果想按需“点菜”只移植部分模块（例如只上 L0 写守卫或 L2 RAM `fastboot boot`），或查阅 OPPO / 真我 / 一加 / 小米等厂商 LK 差异，请先看 [**能力清单与模块化移植索引**](./CAPABILITIES_zh-CN.md)。
>
> **分清原厂 LK 与 LK-Forge 扩展能力**：`oem stg1` 读写槽区、bootloader 下拉取 `expdb`、`fetch:` 分区回读与 RAM `fastboot boot` 均是刷入并冷启动 LK-Forge 镜区之后才具备的能力，**不是**原厂 LK 自带功能。
>
> **架构范围**：一键镜区移植向导（`port_wizard.py`、`build/orchestrate.py`）当前面向 **ARM64 MediaTek LK2**；如果你拿到的是 **ARMv7（32 位）** 原厂镜像，工具会自动识别架构、跳过 AArch64 扫描，并引导你使用 [`docs/SLOT-C-GUIDE_zh-CN.md`](./SLOT-C-GUIDE_zh-CN.md) 编写跨架构 C 槽区模块。

---

## 1. 环境准备与离线自检

### 1.1 安装依赖并运行环境体检

需要 **Python 3.11+** 与 Android Platform-Tools 中的 `fastboot`：

```bash
python -m pip install -r requirements.txt
python scripts/port_wizard.py doctor
```

如果所有必选项显示 `[PASS]`（末尾打印 `DOCTOR: PASS`），说明主机离线构建与仿真环境已就绪。`clang`（用于编译 `slot_c/` C 模块）和 `mtksign`（仅在目标设备需要 CERT2 重签时使用）均为可选项，不影响离线构建与基础验证。

### 1.2 配置本地 `.env.local`

在仓库根目录新建 `.env.local`（已被 `.gitignore` 忽略，不会入库），填入你本机的原厂镜像与工具路径：

```ini
LK_FORGE_STOCK_IMG=/path/to/your/stock-lk.img
LK_FORGE_FASTBOOT=/path/to/platform-tools/fastboot
# 可选：仅目标设备 Preloader 要求重签时配置
# LK_FORGE_MTKSIGN=/path/to/mtksign
# 可选：外部 OEM 重签脚本。契约：`python <tool> <in.img> -o <out.img>`
# LK_FORGE_SIGN_TOOL=/path/to/auto_process_mtk.py
```

`LK_FORGE_MTKSIGN` 提供 **G5** 门要用的 `verify_mtk_image.py` / `sign_mtk_cert.py`
工具链（构建器也用它写入 CERT2 摘要 override）。有些 Preloader 还要求**每个**
sub-image 都带完整厂商 legacy 签名；这类机型再配 `LK_FORGE_SIGN_TOOL`（或
`--sign-tool`）指到你的重签脚本。构建器会在 `lk-forged.img` 旁边产出
`lk-forged-signed.img`，**G5 验的就是这份重签产物**——因为要刷的是它；
`build-verify` 会把它列成 `mirror_signed`，刷机提示也指向它。

G5 的判据：工具自报的 part 数必须等于从镜像字节里数出的图像 part 数（工具乱报/
被截断都过不了），产物的图像 part 数必须等于基座，`VALID == part 数` 且
`INVALID == 0`，且基座那一侧自身也要验签干净。原厂容器可以只给部分 part 上签
（xaga 的 `lk_main_dtb` 原厂就没签：基座 4 个 part、只能验到 3 个），但重签产物
预期 4 个全签。

### 1.3 先跑一遍离线完整性验证

在连接任何手机之前，先在电脑上运行离线验证套件（不触碰任何设备）：

```bash
python verify/run_all.py
```

该套件会执行 16 项强制离线检查（骨架、配置校验、差异闸门与 Unicorn 仿真等）；若 `.env.local`（或环境变量）中配置了原厂镜像，还会额外跑 `EMU_V24`（Z8 端到端生命周期）与 `EMU_XAGA`（xaga 镜区钩子 + 槽模块）。

---

## 2. 声明槽位策略与安全红线

每台设备都必须在 `device.toml` 中明确声明**工作槽**与**兜底槽**：

```toml
[slot_policy]
work     = "lk_a"    # 工作槽：只向此槽写入镜区与尾部槽区（默认推荐）
fallback = "lk_b"    # 兜底槽：始终保持原厂未改动（默认推荐）
```

如果你的设备因分区布局需要对调两个槽位，以 `device.toml` 的声明为准；但修改 `work` 槽后**必须重新编译镜区**，因为设备端加载器会按编译期注入的分区名打开槽区。

> [!CAUTION]
> 以下五条红线在任何情况下都不可打破：
> 1. **永不刷写已声明的兜底槽**（默认 `lk_b`）。
> 2. **永不触碰 `preloader`（包括 `preloader_a` / `preloader_b`）**。
> 3. **绝不撤掉强制 fastboot 安全门**，确保工作槽异常时依然能枚举救援。
> 4. **禁止在用户态 `fastbootd` 下刷写镜区，禁止使用 `--disable-verification`**。
> 5. **调试自定义内核优先使用 RAM `fastboot boot`**，不要直接覆盖原厂 `boot_a`。

---

## 3. 新机型 4 步移植流程

整体流程从只读探测开始，完成离线仿真后才进入真机刷写与冷启动验货：

```text
原厂 stock-lk.img
   │
   ├─ Step 1: port_wizard.py init          生成三层 profile 脚手架 + 静态全零空洞候选
   ├─ Step 2: port_wizard.py scan + IDA    只读扫描候选符号 -> 人工核实 26 项 L1 API、6 处钩子与空洞
   ├─ Step 3: port_wizard.py build-verify  冲突检查 -> 构建镜区与槽区 -> 运行离线门禁
   └─ Step 4: 真机刷写与冷启动验货          只刷 work 槽 -> 回读校验 SHA-256 -> 冷启动 -> 安装槽区
```

### Step 1：初始化三层 Profile（`port_wizard.py init`）

LK-Forge 采用三层继承的 TOML 配置管理机型与固件差异（详见 [`profiles/README.md`](../profiles/README.md)）：

```text
profiles/
├── soc/<soc>.toml                           # 第 1 层：SoC 共享常量与平台立即数
└── devices/<vendor>/<device>/
    ├── device.toml                          # 第 2 层：机型共享（[slot_policy]、[features]、[screen]）
    └── fw/<version>.toml                    # 第 3 层：固件专有（sha256、[[sym]]、[[patch]]、空洞）
```

使用向导初始化新机型（下面以 `acme/phone-x` 的 `v1.0` 固件为例）：

```bash
python scripts/port_wizard.py init \
  --stock /path/to/stock-lk.img \
  --vendor acme --device phone-x --fw v1.0 \
  --soc mt6896 --model "Acme Phone X" \
  --work-slot lk_a --fallback-slot lk_b
```

向导会自动校验原厂镜像的 MTK 容器头（魔数 `0x58881688`）、识别架构、计算 SHA-256、扫描 `>= 256 B` 的连续全零空洞，并生成干净的 `device.toml`、`fw/<version>.toml` 以及同目录的区间台账 `fw/<version>.claims.json`。所有符号初始均为空（`UNKNOWN`），所有空洞均标记 `exec_verified = false`。

---

### Step 2：只读符号扫描与人工核实（`port_wizard.py scan` + IDA / Ghidra）

运行只读扫描器查找候选函数地址：

```bash
python scripts/port_wizard.py scan \
  --stock /path/to/stock-lk.img \
  --profile profiles/devices/acme/phone-x/fw/v1.0.toml
```

`scan` **严格只读，不会改动任何文件**，并遵守“多解即未知”原则：
- `[UNIQUE   ]`（`hits=1`）：唯一候选，仍须在 IDA 或 Ghidra 中核对反汇编后再填入 `addr`。
- `[AMBIGUOUS]`（`hits>1`）：多处命中，必须人工确认，工具绝不替你盲猜。
- `[MISSING  ]`（`hits=0`）：通用特征未命中，需结合日志字符串与交叉引用手工定位。

#### 清单 A：26 项 `L1ApiTable`（ARM64 占 208 字节）

| 偏移 | 名称 | 说明 | 偏移 | 名称 | 说明 |
|---|---|---|---|---|---|
| `+0x00` | `magic` + `CAP` | `LKAPV1\0\0`；`[+0x06]` 存放 `CAP_WRITE_GUARD` 能力位 | `+0x68` | `boot_reason_ptr` | 启动原因指针 |
| `+0x08` | `info` | `fastboot_info` | `+0x70` | `rc_base` | `ram_console` 基址（需核对 `wdt_status`/`exp_type` 偏移） |
| `+0x10` | `bio_open` | 按分区名打开块设备（`bio_open_label`） | `+0x78` | `mtk_halt` | 复位 / 关机入口 |
| `+0x18` | `bio_read` | 块设备读 | `+0x80` | `set_nonrst2` | 写下次启动模式寄存器 |
| `+0x20` | `bio_close` | 关闭块设备 | `+0x88` | `bio_write` | 块设备写 |
| `+0x28` | `gd_ptr` | 全局显示/设备描述符指针 | `+0x90` | `current_time` | 毫秒时钟 |
| `+0x30` | `fbbase_ptr` | 帧缓冲基址指针 | `+0x98` | `ui_state` | 64 B BSS `UI_STATE` 地址 |
| `+0x38` | `disp_update` | `mt_disp_update(x, y, w, h)` | `+0xA0` | `wdt_base` | TOPRGU 看门狗基址 VA |
| `+0x40` | `varlist_ptr` | fastboot 变量链表头 | `+0xA8` | `video_putc` | 原厂控制台单字符输出 |
| `+0x48` | `key_pressed` | `mtk_detect_key(code)` | `+0xB0` | `video_cls` | 清屏 |
| `+0x50` | `pwr_seq_ptr` | 电源键序列计数 | `+0xB8` | `video_ctx` | 控制台上下文指针 |
| `+0x58` | `log_hdr_ptr` | LK 环形日志头 | `+0xC0` | `memalign` | 对齐内存分配 |
| `+0x60` | `log_buf_ptr` | LK 环形日志缓冲 | `+0xC8` | `fail` | `fastboot_fail(reason)` |

> 如果要启用 Boot UEFI 或完整 RAM `fastboot boot`，还需要补齐 `FbuiProSymbols` 中的平台符号（如 `mblock_alloc`、`vmm_alloc_physical`、`kernel_aspace`、`avb_ops`、`va2pa`、`decompress_kernel`、`smc_stub`、`boot_jump` 以及 SoC 立即数）。缺少任意必填项时，构建器会直接拒绝写盘。

#### 清单 B：6 处镜区钩子调用点

1. `drv_video_init()` 之后（存储与显示初始化完成）→ 挂载常驻槽区加载器。
2. Fastboot Logo 绘制点 → 触发 `EVT_FASTBOOT_LOGO` 接管界面。
3. Fastboot 按键轮询循环 → 触发 `EVT_FASTBOOT_TICK` 驱动菜单导航。
4. `platform_dputc` / 早启日志输出点 → 实时转发启动日志。
5. `notify_boot_linux` 之前的 `smart_fbgate` → 异常复位拦截与安全门判定。
   （Z8 直接在 `notify_*` 决策点挂 `bl`；xaga 挂 `mt_boot_init` 里 `bl get_boot_mode` 的调用点，
   由本门返回最终 `boot_mode`：`0x63` 进 fastboot、`0` 走系统，非 0 的原厂模式一律原样透传。）
   （xaga 的 L1 panic 接管挂在 `_panic()` 末尾的 `bl platform_halt`：写 `NONRST2_BOOT_BOOTLOADER`
   后 `platform_halt(REBOOT, SW_RESET)`，避免 `mtk_wdt_config(0)` 之后 panic 空转无看门狗。）
6. Fastboot 命令注册点 → 挂接 84 字节 `fb_boot_dispatch` 转发桩，进入 `EVT_FASTBOOT_BOOT`。

每条 `[[patch]]` 的最小写法：

```toml
[[patch]]
name         = "example_hook_nop"
container    = "lk"           # MTK 分区载荷名（主载荷为 "lk"）
body_off     = 0x1000         # 相对载荷起点 bin@ 偏移（file = body_off + image.payload.bin）
file         = 0x1200         # 可选自检：镜像文件偏移（通常 bin + 0x200）
expect_bytes = "00000000"     # 原厂镜像该偏移处的精确字节
write_bytes  = "1f2003d5"     # 替换字节（长度必须与 expect_bytes 完全相同）
note         = "最小 4 字节 AArch64 NOP 示例"
```

#### 清单 C：核实空洞可执行性与可选写保护

可用独立脚本复核镜像中的全零空洞：

```bash
python scripts/scan_holes.py --stock /path/to/stock-lk.img \
  --profile profiles/devices/acme/phone-x/fw/v1.0.toml --min 256
```

- **绝不盲目设置 `exec_verified = true`**：静态扫描只能找到全零字节，无法保证 MMU 页表对该区域赋予了 `RO+X` 可执行权限。必须核对页表映射或具备真机执行证据后，再改为 `exec_verified = true` 并写明 `provenance`。
- **遵守加载器体积上限**：常驻加载器必须严格留在已验证的镜区空洞内（上限由该机 profile 空洞大小决定，例如 iQOO Z8 为 880 字节，超出即被构建器拒绝）；通过 `oem stg1` 发送的主机临时载荷运行在 RAM 下载缓冲中，不可塞入镜区空洞。
- **可选设备端写保护（`write_guard` 与 `CAP_WRITE_GUARD`）**：`device.toml` 中的 `[features].write_guard` 默认开启（`true`），在设备端按 `POLICY` 拦截对兜底槽与 `preloader` 的误刷，并置位 `L1ApiTable` 的 `CAP_WRITE_GUARD` 标志。若新机暂不启用该功能，可设为 `write_guard = false`（或在构建时传 `--no-write-guard`），开机菜单会自动隐藏 `FALLBACK_RO` / `PRELOADER_RO` 开关，避免出现无效选项。
- **槽区 UI 后端（`[slot_ui].backend`）**：`core/slot_ui.py` 登记了哪些槽模块放得进这个机型，`build-verify` 的产物与 `slot_ctl.py install-fbui` 走同一张表。默认 `fbui_pro`（Ambient + AMBA 资产 + Classic ABL，**要求** profile 填齐 `fbui_pro` 符号）；机型自带渲染器时写 `backend = "fbui_xaga"`（只用 L1 API 表，不要求 `fbui_pro` 符号，产物 `fbui_xaga.sltx`，安装用 `install-fbui --style xaga`）。写错后端名会直接拒绝构建，不会静默回落到别的机型模块。

---

### Step 3：离线构建、冲突检查与仿真验证（`build-verify`）

先单独核对补丁放置是否有区间重叠、越界或原厂字节不匹配：

```bash
python scripts/check_placement.py \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  --stock /path/to/stock-lk.img
```

确认无冲突后，一键构建镜区与 `SLTX` 槽区并运行离线验证（产物自动归档到 `out/<vendor>/<device>/<fw>/`）：

```bash
python scripts/port_wizard.py build-verify \
  --device vivo/iqoo-z8 --fw os5-v24 \
  --stock /path/to/stock-lk.img
```

如遇任何 `UNKNOWN` 必填符号、未核实可执行性的空洞或区间冲突，`build-verify` 会在写盘前直接拒绝退出。

可选步骤：生成可复现的发布校验清单，或编译跨架构裸机 C 槽区：

```bash
python scripts/gen_manifest.py \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  --image out/vivo/iqoo-z8/os5-v24/lk-forged.img \
  --sltx out/vivo/iqoo-z8/os5-v24/fbui_ambient.sltx \
  --out-json out/vivo/iqoo-z8/os5-v24/manifest.json \
  --out-sums out/vivo/iqoo-z8/os5-v24/SHA256SUMS

python scripts/gen_manifest.py --verify out/vivo/iqoo-z8/os5-v24/manifest.json

# 可选：同时编译并仿真 ARM64 + ARMv7 裸机 C 槽区
python slot_c/build_slot_c.py
```

上机前的硬门槛——全仓离线验证必须全部通过：

```bash
python verify/run_all.py
```

---

### Step 4：刷写工作槽、回读校验与冷启动验货

> [!NOTE]
> `port_wizard.py` **绝不会自动刷机**。下面每一步都由你在确认设备与分区名无误后手动执行。

1. **确认兜底槽可用**：先确认你的设备切到已声明的兜底槽（默认 `lk_b`）时能正常进入原生 bootloader `fastboot`。
2. **仅刷写工作槽**：

```bash
fastboot -s <SERIAL> flash lk_a out/vivo/iqoo-z8/os5-v24/lk-forged.img
```

3. **回读校验 SHA-256**：
   - 刷完后先回读镜区区间（`0x0..len(lk-forged.img)`），核对 SHA-256 与构建输出逐字节一致。
   - **重要提示**：冷启动之后，如果你对整个 16 MiB 工作槽分区做全量回读比对，**必须排除 `file 0x606000..0x608000`（8 KiB）**——LK 在开机验签时会向自身分区的这段区间写入 `FKU1` / `BVK1` 运行期记录环（可用 `scripts/fkun_read.py` 与 `scripts/probering_read.py` 解析）。
4. **冷启动验证**（只靠 `oem stg1` 临时加载到内存通过不算闭合）：

```bash
fastboot -s <SERIAL> reboot-bootloader
```

5. **安装热插拔槽区并启用 `POLICY`**（之后修改界面或模块，只需重复这一步，无需再刷镜区）：

```bash
python scripts/slot_ctl.py --serial <SERIAL> \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  install-fbui --style ambient --wait-ms 15000

python scripts/slot_ctl.py --serial <SERIAL> \
  --profile profiles/devices/vivo/iqoo-z8/fw/os5-v24.toml \
  policy --enable --dbglog on --banner on
```

> `--style` 要与 profile 的 `[slot_ui].backend` 对齐（见 [三层 Profile 说明](../profiles/README.md)）：`fbui_pro` 用 `--style ambient` 或 `--style pro`，`fbui_xaga` 用 `--style xaga`。安装完成后要重启一次才生效（槽模块在开机时由 loader 读入内存）。

6. **遇到异常先拉 `expdb` 取证**：做关键测试前建议先清空 `expdb`（`fastboot erase expdb`）；若出现异常重启、卡死或自动回落，第一动作是拉取崩溃日志再排查：

```

python scripts/diag_expdb.py --serial <SERIAL>
# 没有 Z8 私有拉取工具（或目标机有标准 `fetch:`）时：
python scripts/diag_expdb.py --serial <SERIAL> --pull-mode fetch --partition expdb
```

---

## 4. 常见问题与排障

| 现象 / 报错 | 原因 | 解决方法 |
|---|---|---|
| 构建报 `expect_bytes mismatch` 或 SHA-256 不匹配 | 传入的不是纯原厂镜像（例如已打过补丁或来自其他 OTA 版本） | 用 `python scripts/port_wizard.py list --stock <lk.img>` 核对哈希，换回与 profile 严格匹配的纯原厂镜像 |
| `SlotPolicyError: work and fallback must differ` 或 `preloader is forbidden` | `[slot_policy]` 中工作槽与兜底槽相同，或误填了 `preloader` | 在 `device.toml` 中将 `work` 和 `fallback` 设为互不相同的非 `preloader` 分区（默认 `lk_a` / `lk_b`） |
| `build-verify` 报 `UNKNOWN` 必填符号或 `exec_verified=false` 拒绝构建 | 新机 profile 默认所有符号为 `UNKNOWN`、空洞为未验证状态，构建器采取 fail-closed 策略 | 运行 `port_wizard.py scan` 并用 IDA/Ghidra 核实后，逐项填齐符号 `addr` 及已验证空洞的 `exec_verified = true` 与 `provenance` |
| `check_placement.py` 报区间重叠、越界或体积超限 | 补丁区间冲突，或常驻加载器超出了对应空洞容量上限 | 根据 `check_placement.py` 打印的冲突地址调整落点；主机临时 RAM 载荷只走 `oem stg1`，不放入镜区空洞 |
| 主机脚本报缺少 `fastboot` 并以 exit `2` 退出 | 系统 `PATH` 中找不到 `fastboot`，且未配置路径 | 传入 `--fastboot /path/to/fastboot`，或在 `.env.local` 中设置 `LK_FORGE_FASTBOOT=/path/to/fastboot` |
| 手动发送 `fetch:lk_b:1000:1000` 后 USB 卡死或字节错位 | 分区回读命令 `fetch:<part>:0x<off>:0x<len>` 强制要求**小写 `0x` 前缀**；裸十六进制会导致主机与设备字节数解析漂移 | 始终使用带 `0x` 前缀的格式（或直接通过 `scripts/slot_ctl.py` / `core/fetch_patches.py` 发送）。另注意：官方 `fastboot fetch` 子命令依赖设备端实现 `getvar:max-fetch-size` 前端，不能与 `fetch:` 原始命令混用 |
| 冷启动后全分区回读与原产物差约几百字节 | LK 开机验签会向自身分区 `file 0x606000..0x608000` 写入运行期记录环（`FKU1` / `BVK1`） | 全分区回读比对时排除 `file 0x606000..0x608000`，或仅比对镜区本身的长度范围 |
| `expdb` 日志不再更新，或只看到很久之前的旧崩溃 | MTK `PL_LOG_STORE` 在连续 **10 次（`0xa`）**未正常进安卓后会暂停落盘；且 `expdb` 是 2 MiB 环形缓冲会发生绕回 | 用原厂 `boot.img` 正常启动进一次安卓即可重置 10 次计数；关键实验前先执行 `fastboot erase expdb` |
| 菜单 Boot Config 中看不到 `FALLBACK_RO` / `PRELOADER_RO` 开关 | 构建镜区时关闭了写保护（`write_guard = false` 或 `--no-write-guard`），`CAP_WRITE_GUARD = 0` 使界面自动隐藏了这两个开关 | 属于预期防呆行为；若需开启，将 `[features].write_guard` 设为 `true` 并重编刷入镜区 |
| 刷了带强制 fastboot 门的镜区后，每次重启都落 fastboot | `POLICY` 里 `boot_ticket == 0` 且未置 `FLAG_AUTO_BOOT`(bit1) —— 门是 fail-closed 的 | 用 `python scripts/slot_ctl.py --serial <SN> policy --enable --autoboot on`（永久放行）或 `--ticket 1`（一次性放行） |
| 安装 Deep Space Aurora 后仍显示 Classic ABL 或原厂 Logo | `POLICY@0x7F0000` 未启用或校验失败（回退原厂），或 `ambient_assets.amba@0x720000` 缺失/损坏（自动回退 Classic） | 重新执行 `slot_ctl.py install-fbui --style ambient`（同步写入 `SLTX` 与主题资源）并执行 `slot_ctl.py policy --enable` |
| 刷写被拒绝，提示不能在 `fastbootd` 或禁止 `--disable-verification` | 镜区只能在原生 bootloader fastboot 刷写，且严禁关闭校验 | 运行 `fastboot reboot-bootloader` 回到原生 bootloader，并去掉 `--disable-verification` |
| `diag_expdb.py` 报 `pull tool not found` | 默认拉取脚本是 Z8 私有工具，别的机型上不存在 | 加 `--pull-mode fetch` 改走标准 `fastboot fetch <partition>`（WSL 驱 Windows fastboot 时同时给 `--stage-dir /mnt/c/...`）；xaga 的 `expdb` 分区 128 MiB，活跃环是分区末尾 2 MiB 窗口（基址 `0x7E00000`），最后 4 KiB 是 `log_emmc_header`；`diag_expdb.py` 拉整分区时会自动切到这个窗口 |
| 在尚未适配的原厂机上运行 `oem stg1` / `diag_expdb.py` / `fastboot boot` 报错 | 这些命令均由 LK-Forge 镜区提供，原厂 LK 并不支持 | 先完成 Step 1–3 离线构建与仿真，将镜区刷入工作槽并冷启动进入 LK-Forge 后再调用 |
| `port_wizard.py` 提示检测到 ARMv7（32 位）镜像 | 一键镜区扫描与构建链仅面向 ARM64 LK2 | 跨架构 C 槽区开发请转至 [**跨架构 C 槽区开发指南**](./SLOT-C-GUIDE_zh-CN.md) |
| 用 `slot_ctl.py install-fbui` 安装后当次开机看不到变化 | 槽模块是**开机时**由 loader 从工作槽读入内存的，`oem stg1` 覆盖闪存不会刷新已载入的那一份 | 安装完先 `fastboot reboot-bootloader`（或重启）再验证 |
| WSL 驱动 Windows 版 `fastboot.exe` 时 `fastboot stage` 报 `cannot load` | `fastboot stage <file>` 由 fastboot 自己打开文件，它看不到 Linux 路径 | 传 `--stage-dir /mnt/c/...`（或设 `LK_FORGE_STAGE_DIR` 指向 /mnt/<盘> 下的目录），工具会自动转成 `C:\...` 交给 fastboot |

---

延伸阅读：[设备兼容性判断指南](./COMPATIBILITY_zh-CN.md) · [运作原理](./HOW-IT-WORKS_zh-CN.md) · [三层 Profile 说明](../profiles/README.md) · [RAM `fastboot boot`](./FASTBOOT-BOOT_zh-CN.md) · [跨架构 C 槽区开发指南](./SLOT-C-GUIDE_zh-CN.md)。

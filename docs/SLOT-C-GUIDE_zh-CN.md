# 跨架构 C 槽区开发指南与 API 参考（`slot_c/`）

**语言 / Language:** 简体中文 | [English](./SLOT-C-GUIDE.md)

如果你想为开机菜单增加自定义动作、接入自己的诊断工具，或在 **ARM64** 与 **ARMv7（32 位）** MediaTek 设备之间复用同一份启动期业务逻辑，可以直接基于 `slot_c/` 用标准 freestanding C11 编写槽区模块，无需手写汇编，也不必重新修改镜区。

```mermaid
flowchart LR
  SRC["单份 C11 源码<br/>slot_c/src/slot_universal.c"]
  SRC -->|"clang --target=aarch64-none-elf<br/>lld -m aarch64elf"| A64["ARM64 SLTX<br/>(MTK OS4 / OS5)"]
  SRC -->|"clang --target=armv7a-none-eabihf<br/>lld -m armelf"| A32["ARMv7 SLTX<br/>(MTK v5 / 32 位)"]
  A64 --> EMU64["Unicorn ARM64<br/>8 事件 + 负控制验证"]
  A32 --> EMU32["Unicorn ARM32<br/>8 事件 + 负控制验证"]
```

---

## 1. SDK 目录结构

```text
slot_c/
├── include/lk_l1_api.h    # 冻结的 26 项 L1ApiTable、UiState (64 B)、PolicyPage (32 B) 与 L1ApiExtV2
├── link.ld                # 平坦 PIC 链接脚本（.text.entry 固定在偏移 0x0，禁止可写 .data/.bss）
├── src/slot_universal.c   # 单源跨架构参考模块（覆盖全部 8 个标准事件与 fail-closed 校验）
└── build_slot_c.py        # 双架构编译、SLTX 双 CRC32 打包与 ARM64/ARM32 Unicorn 仿真
```

---

## 2. 冻结 ABI 与运行期数据结构

### `L1ApiTable`（26 项，冻结 ABI）

镜区加载器向槽区入口传递 `L1ApiTable *api`，严格包含 26 个指针宽度的表项（**ARM64 占 208 字节，ARMv7 占 104 字节**），由 `lk_l1_api.h` 中的 `_Static_assert` 在编译期锁死布局，与 `core/v24_patches.py` 逐偏移一致。

- 入口函数 `slot_entry()` 第一步必须核对 `api->magic`：ARM64 为 `LKAPV1\0\0`，ARMv7 为 `LKA1`；不匹配时立即 fail-closed 返回 `0`。
- 不在 26 项核心表内的可选平台原语（例如 `mblock_alloc`、`vmm_alloc_physical`、`avb_ops`）通过向后兼容的 `L1ApiExtV2`（魔数 `LEX2`）扩展描述符提供，不会破坏既有 26 项 ABI。

### 关键结构与约束

- **`UiState`（64 B）**：存放在镜区提供的 BSS 区域，保存当前菜单光标、是否已首帧绘制、`POLICY` 标志位及实时日志回调等运行期状态。
- **`PolicyPage`（32 B）**：持久化在工作槽 `0x7F0000`（默认推荐 `lk_a`），带魔数、版本与 IEEE CRC32；任何回写前必须先验旧页合法性。
- **零可写全局段**：槽区代码运行在 `RO+X` 内存页中，`link.ld` 将 `.text.entry` 钉死在偏移 `0x0` 并禁止依赖可写 `.data`/`.bss`；可变状态一律放在栈上、`UiState` 或 64 KiB 独占草稿 RAM 中。

---

## 3. 8 个标准事件分发模型

镜区在启动流程的关键节点调用 `slot_entry(...)`，按事件 ID（`EVT_*`）分派给槽区处理：

| 事件 ID | 宏名 | 触发时机与标准行为 |
|---|---|---|
| `0` | `EVT_LEGACY_STG1` | 主机临时热加载自检；通过 `api->info` 输出架构存活标记（`SLTX-C:A64_ALIVE` / `A32_ALIVE`） |
| `1` | `EVT_EARLY_INIT` | 槽区装载完成后的早启初始化；复位 `UiState.drawn` 并输出 `SLTX-C:EARLY_INIT` |
| `2` | `EVT_FASTBOOT_LOGO` | Fastboot Logo 绘制点；若 `UiState.policy_flags & POLICY_FLAG_SLOT_EXEC` 有效则返回 `1` 接管屏幕，否则返回 `0` 回退原厂 Logo |
| `3` | `EVT_FASTBOOT_TICK` | Fastboot 非阻塞按键轮询；检测音量键边沿并更新 `UiState.sel`，双音量组合键返回 `2` |
| `4` | `EVT_BOOT_BANNER` | 进入 Linux 之前；按 `POLICY_FLAG_MODE_BANNER` / `POLICY_FLAG_BOOT_BANNER` 决定是否输出启动横幅 |
| `5` | `EVT_FASTBOOT_BOOT` | 收到 `fastboot boot` 载荷；参考实现校验完整 8 字节 `ANDROID!` 或 PE/COFF `MZ` + `PE\0\0`，经 `api->memalign(0x1000, size)` 拷贝；非法载荷调用 `api->fastboot_fail` 并返回 `0` |
| `6` | `EVT_ISSUE_TICKET` | 签发一次性启动票据；读工作槽 `POLICY@0x7F0000`，验证魔数、版本与 IEEE CRC32 后递增 `boot_ticket`（上限 16）并回写，损坏页拒写（xaga 的 `fbui_xaga` 槽模块按同一契约实现了 6/7 两个事件，镜像在 `cmd_reboot` 与 `cmd_reboot_recovery_common` 两处各挂一个派发器） |
| `7` | `EVT_REMOTE_CMD` | 主机扩展遥控命令：`1`=PING、`2`=RESET_AB_RETRY（先验 `misc@0x800` 的 `BCAB` 魔数与旧 CRC32 再写回 `tries=7/7`；**无 `BCAB` 的机型不支持，直接跳过**）、`3`=STATUS、`4`=UI_STATE、`>=0x100`=带越界保护的 `expdb` 64 B 分页读取（页号上限由设备 ring 大小决定：各机都是分区末尾 2 MiB 窗口（`log_emmc_header` 在最后 4 KiB）→ 32768 页；xaga 的 `expdb` 分区 128 MiB、窗口基址 `0x7E00000`） |

> [!NOTE]
> `slot_universal.c` 中的 `EVT_FASTBOOT_BOOT` 处理器是精简示例骨架。完整的零堆占用 `mblock_alloc` + `AvbOps` + 自动 AVB 尾重定向实现见 `core/fbui_pro.py` 与 [**RAM `fastboot boot` 与 UEFI 交棒**](./FASTBOOT-BOOT_zh-CN.md)。

---

## 4. 编译与双架构离线仿真

需要安装 `clang`、`lld` 与 `llvm-objcopy`（Windows 推荐使用 MSYS2 的 `mingw-w64-clang-x86_64-clang` / `lld` 或官方 LLVM；构建脚本会自动搜索 `PATH`、`LLVM_DIR`、`CLANG_DIR` 与 `MSYS2_ROOT`）。

```bash
# 同时编译 ARM64 + ARMv7，打包 SLTX，并在 Unicorn 中跑完 8 事件 + 负控制仿真
python slot_c/build_slot_c.py

# 仅编译 ARM64 目标
python slot_c/build_slot_c.py --arch arm64

# 仅编译输出到指定目录（跳过仿真）
python slot_c/build_slot_c.py --no-emu --out-dir out/slot_c
```

`build_slot_c.py` 会依次执行三步：

1. 使用 `-std=c11 -ffreestanding -nostdlib -fno-builtin -fno-stack-protector -fPIC -Os -Wall -Wextra -Werror` 编译 ARM64 与 ARMv7 目标并链接成位置无关平坦二进制。
2. 打包为 `SLTX` 容器，并调用 `core.slotfmt.verify_slot_package()` 核验包头与正文双 CRC32。
3. 在 Unicorn（ARM64 与 ARM32）中完整执行全部 8 个标准事件及负控制（错 magic、截断 `ANDROID!`、损坏 `POLICY` CRC、损坏 `BCAB` CRC、`expdb` 越界页号）。

---

## 5. ARMv7（MTK v5）小分区解耦策略

现代 ARM64 MediaTek 设备的 `lk_a` / `lk_b` 分区通常为 16 MiB，可直接把 `SLTX` 存放在已声明工作槽的 `0x700000`（默认推荐 `lk_a`）。

而老一代 **MTK v5（ARMv7）** 设备的 `lk` 分区往往只有 1–4 MiB，尾部放不下独立槽区。为此，加载器在设备 profile 中通过 `(slot_part, slot_off)` 把槽区存储位置与 `lk` 分区彻底解耦——ARMv7 机型可以把 `SLTX` 指向任意空闲分区偏移（例如 `expdb`、`para` 或 `misc` 的未使用区间），而上层 C 模块代码与主机遥控协议保持完全一致。

### 主机 USB 控制（`oem stg1`）

带有升级版 ARMv7 `oem stg1` 处理器的镜区，可以免重刷整个 `lk` 分区，直接通过 USB 热更新槽区模块、改写 `POLICY` 页面并派发遥控命令：

```bash
python scripts/lk32_ctl.py --serial <SN> slot path/to/module.sltx     # 暂存 + `oem stg1 slot`
python scripts/lk32_ctl.py --serial <SN> policy --enable --dbglog on  # 暂存 + `oem stg1 policy`
python scripts/lk32_ctl.py --serial <SN> remote ping                  # `oem stg1 remote 0x1`
python scripts/lk32_ctl.py --serial <SN> expdb --page 0 --count 16    # expdb 环形区 64 B 分页
python scripts/lk32_ctl.py --self-test                                # 仅离线校验
```

ARM64 机型（如 Z8 / xaga）用同一套线协议的 `scripts/slot_ctl.py remote`：

```bash
python scripts/slot_ctl.py --serial <SN> remote ping      # `oem stg1 remote 0x1`
python scripts/slot_ctl.py --serial <SN> remote status    # `REMOTE:STATUS_A64`
python scripts/slot_ctl.py --serial <SN> remote ui        # `UI:AMBIENT_OK` 等
python scripts/slot_ctl.py --serial <SN> remote expdb:0   # expdb ring 第 0 页 64 B
```

设备端会先核验魔数、版本、包头 CRC、正文 CRC 与边界，再写入 profile 声明的工作槽并立即重载；任何畸形包都会 fail-closed 返回 `LKF: bad package`。`lk32_ctl.py` 在拉起 `fastboot` 之前会本地复验 SLTX 包、`POLICY` 的 CRC32、`expdb` 页号边界以及 `[slot_policy]` 红线。

---

## 6. 自定义模块开发建议

1. **所有输入先校验再动手**：对魔数、长度、页号和 CRC32 保持 fail-closed，遇到异常参数宁可返回 `0` 回退原厂，也不要冒险写闪存。
2. **不硬编码设备地址**：一切显示、块设备、按键、内存分配与日志输出全部走 `L1ApiTable`，确保同一份 `.c` 文件能够跨固件版本与跨架构编译。
3. **先在 Unicorn 跑过负控制再上机**：新增事件或命令时，先在 `slot_c/build_slot_c.py` 里补上正向用例和错误输入用例，确认双架构全绿后再通过 `scripts/slot_ctl.py` 热更新到工作槽。

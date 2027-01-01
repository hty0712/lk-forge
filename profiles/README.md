# profiles/ — 三层机型与固件配置

每个 profile 描述一台目标设备的原厂 LK：镜像 SHA-256、符号地址、可用空洞、槽位策略与镜区补丁。所有机型相关数字都只从这里读取。

## 目录结构

```text
profiles/
├── template-minimal.toml           # 零机型残留的最小空白模板（所有符号默认 UNKNOWN）
├── soc/
│   └── mt6896.toml                 # 第 1 层：SoC 级共享常量与平台立即数
├── devices/
│   └── vivo/
│       └── iqoo-z8/
│           ├── device.toml         # 第 2 层：机型共享配置（[slot_policy] / [device] / [screen]）
│           └── fw/
│               └── os5-v24.toml    # 第 3 层：固件专有配置（sha256 / 符号表 / 钩子 / 空洞）
└── z8-v24-public.toml              # 扁平格式参考件（向后兼容）
```

`core/profile_loader.py` 负责解析 `extends` 多级继承（自动检测循环引用、深度合并表项、`[[sym]]` 与 `[[patch]]` 按 `name` 覆写），并支持按原厂镜像 SHA-256 自动匹配 `profiles/devices/**/fw/*.toml`。

未显式指定 `--out` 时，构建产物会自动归档到 `out/<vendor>/<device>/<fw>/`。

## 槽位策略

```toml
[slot_policy]
work     = "lk_a"   # 工作槽（默认推荐）
fallback = "lk_b"   # 兜底槽（保持原厂未改动）
```

| 字段 | 含义 |
|---|---|
| `extends` | 可选，父级 TOML 相对路径（字符串或字符串数组） |
| `schema_version` | 配置文件格式版本 |
| `[slot_policy]` | `work` 与 `fallback`，必须互不相同，且均不可为 `preloader` |
| `image.sha256` | 原厂镜像 SHA-256，构建前严格核对，不符即拒绝 |
| `image.payload` | `{bin, size}` 主载荷范围 |
| `image.alias_base` | 虚拟地址别名基址 |
| `image.allow_bin` | 允许放置补丁的半开偏移区间 |
| `[[sym]]` | `name / addr / hits / kind / sig / auto`；缺 `addr` 或 `hits != 1` 视为 `UNKNOWN` |
| `[cave]` | 空洞声明；`exec_verified = true` 必须附带 `provenance` 证据说明 |
| `[arena]` | 运行期内存布局决策 |
| `[slot_ui]` | 槽区 UI 后端：`backend = "fbui_pro"`（默认）或 `"fbui_xaga"`，见下 |

未定位的符号保持省略 `addr`（`UNKNOWN`）。构建器与 `scripts/port_wizard.py` 遇到缺失的必填符号或未核实可执行性的空洞会直接拒绝构建。

### `[slot_ui]` 槽区 UI 后端

`core/slot_ui.py` 是唯一登记处，`build-verify` 的槽模块产物与 `slot_ctl.py install-fbui`
都按它分派，未声明的后端名一律拒绝（不会静默回落到别的机型模块）。

| `backend` | 说明 | 是否要求 profile 的 `fbui_pro` 符号 |
|---|---|---|
| `fbui_pro`（默认） | Ambient + AMBA 主题资源 + Classic ABL，产物 `fbui_ambient.sltx` / `ambient_assets.amba` / `fbui_pro.sltx` | 是 |
| `fbui_xaga` | 机型本地渲染器（只读 L1 API 表 + 原厂菜单项表），产物 `fbui_xaga.sltx`，安装用 `install-fbui --style xaga` | 否 |

## 常用脚手架命令

```bash
python scripts/port_wizard.py doctor
python scripts/port_wizard.py init --stock <stock-lk.img> --vendor <vendor> --device <device> --fw <version>
python scripts/port_wizard.py scan --stock <stock-lk.img> --profile profiles/devices/<vendor>/<device>/fw/<version>.toml
python scripts/port_wizard.py build-verify --device vivo/iqoo-z8 --fw os5-v24
```

详细移植流程见 [`docs/PORTING_zh-CN.md`](../docs/PORTING_zh-CN.md) / [`docs/PORTING.md`](../docs/PORTING.md)。

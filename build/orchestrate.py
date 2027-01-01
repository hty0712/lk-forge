#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build/orchestrate.py — 编排器：profile + 模块 manifest → **镜像**（整条流水线唯一的写镜像者）。

    python build/orchestrate.py --profile profiles/z8-v24-public.toml --modules stage1,fbgate,selftest \
        --out out/z8-stage1.img

职责边界：
  * **profile** 决定地址（符号、alias_base、allow_bin）与基座（sha256 / path）；
  * **manifest** 决定内容（source / source_bin / size / carrier）与依赖；
  * **模块** 不含地址：模板里的 `{{SYM_LO}}/{{SYM_HI}}` 由本文件从 profile 填。

落点：bootstrap 模块由 claims.json（经 builds/plan.py 的同一套分配函数）决定；
第二台设备若没有 claims，可用 `--place <mod>=0xADDR --unverified-ok` 显式指定（会大声告警）。

闸门（本文件内置跑；三态 PASS / RED / UNKNOWN —— **只有 PASS 是绿**）：
  G0  claims.image_sha256 == 这份基座实测 sha256（P2：不符 ⇒ exit 3，打印期望/实际）
  G1  基座 sha256 == profile.image.sha256
  G2  产物 file 0xE244 必须是 nop；坐标对该基座不适用 ⇒ UNKNOWN-red，须 `--allow-skip G2` 才放行
  G5  `verify_mtk_image.py --all` 的 VALID 数 == 产物 part 数，**且**产物 part 数 == 基座 part 数
  P1  manifest 的 needs / depends_on 强校验：判据函数就是 builds/plan.py 的
      `missing_needs()` / `check_deps()`（同一个函数，两侧不可能一个说绿一个说拒）
  P3  每条补丁写完**立刻回读**新字节；落盘后再从盘上回读一次（覆盖块重算/裁剪/后一条补丁
      改回去都只能在这一步抓到）；任何一条不符 ⇒ exit 3

SKIP 不许当绿：UNKNOWN 默认计入红；只有 `--allow-skip <G0|G2|G5>` 显式点名才放行，
且输出里必须写"放行 —— 不是通过"。

摘要：改字节后**不重签**（本机无密钥），而是把新摘要写进 CERT2 的 `hash-override` 块
（`sign_mtk_cert.build_hash_override_block`），签名覆盖范围不变 ⇒ 验签器仍判 VALID。

退出码：0 = 出镜像且闸门全过；2 = 用法/REFUSE；3 = 闸门红。
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "build")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from core.lkprofile import MtkImageError, MtkLkImage, parse_mtk_parts
from core.paths import get_var, resolve_path, signer_dir
from core.policy import CAP_WRITE_GUARD
from core.profile_loader import (
    ProfileError,
    default_artifact_dir,
    load_profile,
    load_profile_with_meta,
    resolve_profile_spec,
)
from core.slot_policy import DEFAULT_FALLBACK_SLOT, DEFAULT_WORK_SLOT, validate_pair

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

PAYLOAD_FILE_OFF = 0x200          # file = bin + 0x200
SIGNER_DEFAULT = signer_dir()

# 三态闸门（P4）：**只有 PASS 是绿**。UNKNOWN = "条件不适用 / 核不了"，默认计入红。
# 想让 UNKNOWN 放行，必须显式 `--allow-skip <闸门名>`，且输出里写"放行 —— 不是通过"。
GATE_PASS, GATE_RED, GATE_UNKNOWN, GATE_NA = "PASS", "RED", "UNKNOWN", "N/A"
GATE_IDS = ("G0", "G2", "G5")     # 可被 --allow-skip 点名的闸门；P1/P3 是硬判据，不许跳


def report(gid: str, state: str, why: str, allow_skip: set) -> bool:
    """打印一条闸门结论，并回答"这条算不算通过"。"""
    waived = state == GATE_UNKNOWN and gid in allow_skip
    print("%s  %s : %s" % (gid, state + "(放行)" if waived else state, why))
    if state == GATE_PASS:
        return True
    if waived:
        print("     ALLOW-SKIP %s：UNKNOWN 被 --allow-skip 显式放行 —— 它不是通过，只是"
              "「这条今天没验」被记了账" % gid)
        return True
    return False


def refuse(msg: str) -> int:
    print("REFUSE: " + msg)
    return 2


def gate_line(states: dict, okp: bool) -> str:
    """`GATES:` 总判那一行（顺序固定；没跑到的闸门不出现，P1/P3 是硬判据恒列出）。"""
    parts = ["%s=%s" % (g, states[g]) for g in ("G0", "G1", "G2", "G5") if g in states]
    parts.append("P1=PASS")
    parts.append("P3=%s" % (GATE_PASS if okp else GATE_RED))
    return " ".join(parts)


def norm_path(p: str) -> Path:
    """展开占位符（${WORK_ROOT} 等）与 Git-Bash 风格路径。"""
    return resolve_path(p)


def load_toml(p: Path) -> dict:
    return load_profile(p)


def merge_profile(base: dict, overlay: dict) -> dict:
    """合并公开 profile 与自定义 overlay（overlay 优先；[[patch]]/[[sym]] 等按 name 覆盖或追加）。"""
    out = dict(base)
    for k, v in overlay.items():
        if k not in out:
            out[k] = v
        elif isinstance(out[k], dict) and isinstance(v, dict):
            merged_d = dict(out[k])
            merged_d.update(v)
            out[k] = merged_d
        elif isinstance(out[k], list) and isinstance(v, list):
            merged_l = list(out[k])
            idx_by_name = {
                item.get("name"): i
                for i, item in enumerate(merged_l)
                if isinstance(item, dict) and "name" in item
            }
            for item in v:
                if isinstance(item, dict) and "name" in item and item["name"] in idx_by_name:
                    merged_l[idx_by_name[item["name"]]] = item
                else:
                    merged_l.append(item)
            out[k] = merged_l
        else:
            out[k] = v
    return out


_V24_DYNAMIC_NAMES = frozenset({
    "smart_fbgate_0x7D0",
    "boot_slot_ui_0xC90",
    "l1_api_table_0x5B0",
    "guard_policy_read_0x1880",
    "guard_body_0x22D8",
    "guard_flash_hook",
    "guard_erase_hook",
})


def resolve_profile_policy(prof: dict, write_guard_override: bool | None = None) -> tuple[str, str, bool]:
    """Resolve and validate ([slot_policy].work, [slot_policy].fallback, [features].write_guard)."""
    sp = prof.get("slot_policy") or {}
    if not isinstance(sp, dict):
        raise ValueError("[slot_policy] must be a table")
    work, fallback = validate_pair(
        str(sp.get("work", DEFAULT_WORK_SLOT)),
        str(sp.get("fallback", DEFAULT_FALLBACK_SLOT)),
    )
    feats = prof.get("features") or {}
    if not isinstance(feats, dict):
        raise ValueError("[features] must be a table")
    wg = bool(feats.get("write_guard", True)) if write_guard_override is None else bool(write_guard_override)
    return work, fallback, wg


def synthesize_v24_patches(
    prof: dict,
    work_slot: str,
    fallback_slot: str,
    enable_write_guard: bool,
    overlay_patch_names: set[str] | None = None,
) -> tuple[dict, int]:
    """Filter optional feature patches and re-emit slot/feature-dependent v24 patches."""
    ov_names = overlay_patch_names or set()
    patches = prof.get("patch") or []
    has_v24 = any(p.get("name") in _V24_DYNAMIC_NAMES for p in patches)
    gen = None
    if has_v24:
        from core.v24_patches import emit_all_v24_profile_patches
        gen = emit_all_v24_profile_patches(
            work_slot=work_slot,
            fallback_slot=fallback_slot,
            enable_write_guard=enable_write_guard,
        )

    out_patches: list[dict] = []
    skipped_feature = 0
    for pt in patches:
        name = pt.get("name", "")
        if pt.get("feature") == "write_guard" and not enable_write_guard:
            skipped_feature += 1
            continue
        if (
            gen is not None
            and name in _V24_DYNAMIC_NAMES
            and name not in ov_names
            and name in gen
            and int(pt.get("body_off", -1)) == int(gen[name]["body_off"])
        ):
            updated = dict(pt)
            updated["expect_bytes"] = gen[name]["expect"]
            updated["write_bytes"] = gen[name]["write"]
            out_patches.append(updated)
        else:
            out_patches.append(pt)

    out_prof = dict(prof)
    out_prof["patch"] = out_patches
    feats = dict(prof.get("features") or {})
    feats["write_guard"] = enable_write_guard
    out_prof["features"] = feats
    return out_prof, skipped_feature


def verify_post_build_policy(
    blob: bytes,
    applied: list,
    work_slot: str,
    fallback_slot: str,
    enable_write_guard: bool,
) -> list[str]:
    """Verify on-disk output embeds declared [slot_policy] and runtime CAP_WRITE_GUARD."""
    bad: list[str] = []
    want_work = work_slot.encode("ascii") + b"\x00"
    want_fb = fallback_slot.encode("ascii") + b"\x00"
    applied_by_name = {name: (off, new, pt) for name, off, new, pt in applied}

    if "boot_slot_ui_0xC90" in applied_by_name:
        _off, new, pt = applied_by_name["boot_slot_ui_0xC90"]
        off, _ = patch_write_off(pt, blob)
        seg = blob[off:off + len(new)]
        if seg[-8:][:len(want_work)] != want_work:
            bad.append(
                f"boot_slot_ui_0xC90 尾部槽名不符：期望 {work_slot!r}，实得 {seg[-8:]!r}"
            )

    if "smart_fbgate_0x7D0" in applied_by_name:
        _off, new, pt = applied_by_name["smart_fbgate_0x7D0"]
        off, _ = patch_write_off(pt, blob)
        seg = blob[off:off + len(new)]
        if want_work not in seg[-16:]:
            bad.append(
                f"smart_fbgate_0x7D0 尾部未嵌入声明工作槽 {work_slot!r}（实得 {seg[-16:]!r}）"
            )

    if "l1_api_table_0x5B0" in applied_by_name:
        _off, _new, pt = applied_by_name["l1_api_table_0x5B0"]
        off, _ = patch_write_off(pt, blob)
        cap_flags = struct.unpack_from("<H", blob, off + 6)[0]
        got_cap = bool(cap_flags & CAP_WRITE_GUARD)
        if got_cap != enable_write_guard:
            bad.append(
                f"l1_api_table_0x5B0 CAP_WRITE_GUARD={int(got_cap)} != 期望 {int(enable_write_guard)}"
            )

    if "guard_body_0x22D8" in applied_by_name:
        if not enable_write_guard:
            bad.append("write_guard=false 但 guard_body_0x22D8 被写入镜像")
        else:
            _off, new, pt = applied_by_name["guard_body_0x22D8"]
            off, _ = patch_write_off(pt, blob)
            seg = blob[off:off + len(new)]
            if want_fb not in seg or want_work not in seg:
                bad.append(
                    f"guard_body_0x22D8 未嵌入声明的 fallback={fallback_slot!r}/work={work_slot!r}"
                )
    elif not enable_write_guard:
        leaked = [nm for nm in applied_by_name if nm.startswith("guard_")]
        if leaked:
            bad.append(f"write_guard=false 但存在 guard 补丁：{', '.join(leaked)}")

    return bad


# ---------------------------------------------------------------- 源码 → 机器码
RE_LABEL = re.compile(r"^([A-Za-z_.][\w.]*):\s*$")
RE_ASCiz = re.compile(r'^\.asciz\s+"(.*)"\s*$')
RE_ADR = re.compile(r"^(adr|adrp)\s+(x\d+)\s*,\s*([A-Za-z_.][\w.]*)\s*$")


def assemble(src_text: str, base_va: int, syms: dict, asm_size: int | None) -> bytes:
    """把模块 .S 变成机器码：注释剥离 → 占位符替换 → adr 标签解析 → keystone → 追加 .asciz 数据。

    keystone 的 ARM64 `adr xN, imm` 把 imm 当**字节偏移**（实测 `adr x0,#9` → `10 d7 ...`），
    不是绝对地址；所以这里按"代码 4 B 一条 + 数据紧随其后"的固定布局算出偏移再代入。
    """
    lines = []
    for raw in src_text.splitlines():
        ln = raw.split("//")[0].rstrip()
        if ln.strip():
            lines.append(ln)

    # 标签绑定：标签指向"紧随其后的那一项"（指令 → 代码偏移；.asciz → 数据偏移）
    labels = {}
    code, data, pending = [], [], []
    for ln in lines:
        m = RE_ASCiz.match(ln.strip())
        if m:
            data.append(m.group(1).encode("latin-1") + b"\x00")
            for p_ in pending:
                labels[p_] = ("data", len(data) - 1)
            pending.clear()
            continue
        m = RE_LABEL.match(ln.strip())
        if m:
            pending.append(m.group(1))
            continue
        code.append(ln.strip())
        for p_ in pending:
            labels[p_] = ("code", len(code) - 1)
        pending.clear()
    for p_ in pending:
        labels[p_] = ("end", None)

    code_len = 4 * len(code)
    data_off = (code_len + 3) // 4 * 4
    blob = b"".join(data)
    if asm_size is not None and data_off + len(blob) != asm_size:
        raise ValueError("布局与 manifest.size 不符：code %d + data %d = %d ≠ %d"
                         % (code_len, len(blob), data_off + len(blob), asm_size))
    data_at, off = [], 0
    for d in data:
        data_at.append(off)
        off += len(d)

    def label_offset(name):
        kind, idx = labels[name]
        if kind == "code":
            return 4 * idx
        if kind == "data":
            return data_off + data_at[idx]
        return code_len

    out = []
    for i, ln in enumerate(code):
        # 分支到标签：keystone 的 b/b.cond/cbz/cbnz 接受"绝对 VA"，这里把标签换成 VA
        mb = re.match(r"^(bl|b|b\.[a-z]{2}|cbz|cbnz)\s+(.+)$", ln)
        if mb:
            op, args = mb.group(1), mb.group(2)
            tail = args.split(",")[-1].strip()
            if tail in labels:
                pre = args.rsplit(",", 1)[0] + "," if "," in args else ""
                out.append("%s %s #0x%X" % (op, pre, base_va + label_offset(tail)))
                continue
        m = RE_ADR.match(ln)
        if not m:
            out.append(ln)
            continue
        op, reg, lab = m.group(1), m.group(2), m.group(3)
        if lab not in labels:
            raise ValueError("adr 引用了未知标签 %r" % lab)
        if op == "adrp":
            raise ValueError("adrp 标签解析未实现（本仓库模板不用 adrp 引用数据）")
        rel = label_offset(lab) - 4 * i               # 相对本条指令的字节偏移
        out.append("adr %s, #%d" % (reg, rel))

    def sub(mo):
        key = mo.group(1)
        if key not in syms:
            raise ValueError("模板占位符 {{%s}} 在 profile 里没有对应符号" % key)
        return str(syms[key])

    src = "\n".join(out)
    src = re.sub(r"\{\{([A-Z0-9_]+)\}\}", sub, src)
    if "{{" in src:
        raise ValueError("模板仍有未替换占位符")

    import keystone as K
    ks = K.Ks(K.KS_ARCH_ARM64, K.KS_MODE_LITTLE_ENDIAN)
    enc, _ = ks.asm(src, addr=base_va)
    code_bytes = bytes(enc)
    if len(code_bytes) != code_len:
        raise ValueError("汇编长度 %d ≠ 预估 %d（有指令没被识别？）" % (len(code_bytes), code_len))
    return code_bytes + bytes(data_off - code_len) + blob


def symbol_map(prof: dict) -> dict:
    """profile 的 [[sym]] → {NAME: value}，同时给每个符号提供 _LO/_HI 两个 16 位半。"""
    # profile 记法：**函数写 bin、全局写 VA 低 32 位、立即数写完整 64 位值**
    # （见 tools/lkprofile.py 头注释），与 core/m3_payloads.py::load_syms_from_profile
    # 以及 core/fbui_pro_parts/symbols.py::FbuiProSymbols.from_profile 同口径：
    #   func   → alias_base + bin
    #   global → 0xFFFF000000000000 | low32（64 位 VA 原样）
    #   imm/其它 → 原样（64 位立即数本身就是完整值）
    # 注意：旧写法 `alias | low32` 只在 alias 低 32 位恰为 0x80000000 时与
    # `0xFFFF000000000000 | low32` 等价；alias_base=0xFFFF000050F00000 的机型
    # 会算成 0xFFFF000051F203F8（错位），故统一为高位掩码拼法。
    alias = int(prof["image"]["alias_base"])
    out = {}
    for s in prof.get("sym", []):
        if "addr" not in s:
            continue
        v = int(s["addr"])
        kind = s.get("kind")
        if kind == "func":
            va = alias + v
        elif kind == "global":
            va = (0xFFFF000000000000 | (v & 0xFFFFFFFF)) if v < 0x100000000 else v
        else:
            va = v
        low = va & 0xFFFFFFFF
        out[s["name"].upper()] = va
        out[s["name"].upper() + "_LO"] = low & 0xFFFF
        out[s["name"].upper() + "_HI"] = (low >> 16) & 0xFFFF
    out["ALIAS_BASE"] = int(prof["image"]["alias_base"])
    return out


def load_generator(mid: str, man: dict):
    """manifest 的 `generator`：模块自带的发射器（纯函数 `emit(base_bin, syms, consts)`）。

    为什么要有这条载具：像 `bv` 这种"代码里有 RSA/Probe 例程、落点要参与 PC 相对寻址、
    中间还必须留两段空档"的模块，.S + 占位符那套表达不了（占位符只能拼立即数，拼不了
    "两遍装配后自己定串址"）。发射器仍然只**产出字节**：写镜像的只有本文件。
    """
    d = Path(man["_dir"]) if man.get("_dir") else (ROOT / "modules" / mid)
    path = d / man["generator"]
    if not path.exists():
        raise FileNotFoundError("模块 %s 的 generator %r 不存在" % (mid, str(path)))
    name = "genmod_%s" % mid.replace("-", "_").replace(".", "_")
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod                     # 让发射器内部的相对 import / 再入可用
    spec.loader.exec_module(mod)
    if not hasattr(mod, "emit"):
        raise AttributeError("%s 没有 emit(base_bin, syms, consts)" % path.name)
    return mod, d


def module_blob(mid: str, man: dict, prof: dict, extra: dict | None = None) -> bytes:
    # 模块目录默认 ROOT/modules；`_dir` 由 --modules-root 注入（只给 scratch 夹具用，默认路径不变）
    d = Path(man["_dir"]) if man.get("_dir") else (ROOT / "modules" / mid)
    if "source_bin" in man:
        blob = (d / man["source_bin"]).read_bytes()
        return blob
    src = man.get("source")
    path = (d / src) if src else None
    if path is None:
        for cand in (d / (mid + ".S"), d / (mid + ".s")):
            if cand.exists():
                path = cand
                break
    if path is None or not path.exists():
        if man.get("generator"):
            # 生成器载具（另一个写者也不冲突：source/source_bin 优先，见上）
            return _blob_from_generator(mid, man, prof, extra, d)
        raise FileNotFoundError("模块 %s 没有 source/source_bin，也没有 %s.S" % (mid, mid))
    text = path.read_text(encoding="utf-8")
    base_va = int(prof["image"]["alias_base"]) + int(man["_bin"])
    syms = symbol_map(prof)
    if extra:
        syms.update(extra)
    return assemble(text, base_va, syms, int(man["size"]))


def _blob_from_generator(mid: str, man: dict, prof: dict, extra, gdir: Path) -> bytes:
    """`generator` 载具：落点由 claims 分配后注入 `_bin`，发射器按"相对落点"的布局铺字节。"""
    if man.get("_bin") is None:
        raise ValueError("模块 %s 用 generator 载具但没有落点（_bin=None）" % mid)
    mod, _d = load_generator(mid, man)
    cpath = man.get("_consts_file_override") or (gdir / man.get("consts", "consts.toml"))
    consts = load_toml(Path(cpath))
    syms = symbol_map(prof)
    if extra:
        syms.update(extra)
    blob, layout = mod.emit(int(man["_bin"]), syms, consts)
    man["_layout"] = layout
    return blob


def _mod_syms(prof: dict, allocs: dict) -> dict:
    """分配结果 → `MOD_<ID>_BIN` / `MOD_<ID>_VA` 两个符号，喂给模块发射器。

    为什么要有这条：模块之间可以**互相引用**（`fbauto` 要 `bl` 进 stage1 那个冻结件里的
    例程），而"被引用那个模块落在哪"只有分配之后才知道。把分配结果当符号表注入，
    比让模块自己写死偏移安全 —— 写死偏移等于模块自选落点，正是本仓库禁止的那件事。
    """
    alias = int(prof["image"]["alias_base"])
    extra = {}
    for mid, a in allocs.items():
        if a is None or a[0] is None:
            continue
        key = str(mid).upper().replace("-", "_").replace(".", "_")
        extra["MOD_%s_BIN" % key] = int(a[0])
        extra["MOD_%s_VA" % key] = alias + int(a[0])
    # 钩点信息也当符号给宿主模块：模块要"补跑站点原指令"，就必须知道那条指令原来指向哪。
    # 站点坐标与 target 都来自 profile（模块不许自选），这里只是换个形式递进去。
    by_owner = {}
    for t in prof.get("trampoline", []):
        if t.get("builder", "self") != "module" or not t.get("owner"):
            continue
        by_owner.setdefault(t["owner"], []).append(t)
        key = str(t.get("name", "?")).upper().replace("-", "_").replace(".", "_")
        extra["HOOK_%s_ORIG_VA" % key] = alias + int(t["target"])
    # ⚠ 不给"无后缀的 HOOK_ORIG_VA"：有多个钩点宿主时它会被后者覆盖（本轮 R4 抓到的真 bug——
    #   fbauto 的蹦床因此 bl 到了 fbdraw 的 target）。模块请用 HOOK_<名字>_ORIG_VA。
    for owner, ts in by_owner.items():
        if len(ts) == 1:
            key = str(owner).upper().replace("-", "_").replace(".", "_")
            extra["HOOK_FOR_%s_ORIG_VA" % key] = alias + int(ts[0]["target"])
            extra["HOOK_FOR_%s_SITE_VA" % key] = alias + int(ts[0]["site_bin"])
    return extra


def _image_triples(blob: bytes, signer: Path) -> list:
    """[(target, cert2)] —— 每个图像 part 跟着它自己的 cert1/cert2（verify_mtk_image 的三元组口径）。

    2026-12-23 rominfo 迁移实证：Z8 容器是 4 对（lk / bl2_ext / aee / lk_main_dtb），
    `verify_mtk_image --all` 逐对验签名与摘要——只重签第一对（lk）时，bl2_ext 上
    改一个字节就会让 4/4 变 3/4。本函数把口径与验签器对齐。
    """
    sys.path.insert(0, str(signer))
    import sign_mtk_cert as S
    parts = S.parse_part_headers(blob)
    out = []
    for i in range(len(parts) - 2):
        thdr = parts[i][4]
        if (thdr.img_type >> 24) == (S.IMG_TYPE_GROUP_CERT >> 24):
            continue
        # cert1 的 img_type == IMG_TYPE_GROUP_CERT 本值（0x02000000，签名器没有独立常量）
        if parts[i + 1][4].img_type != S.IMG_TYPE_GROUP_CERT:
            continue
        if parts[i + 2][4].img_type != S.IMG_TYPE_CERT2:
            continue
        out.append((parts[i], parts[i + 2]))
    return out


def pad_container_tail(img: bytearray, signer: Path) -> int:
    """用零把镜像补到「最后一个 part 的对齐尾」——只在需要时补（返回补了几字节）。

    为什么需要：`verify_mtk_image.py --all` 会要求文件覆盖末段的 padded data；
    有些原厂容器（xaga）把自己的文件尾停在 padded 尾前 4 B，于是同一个验签器在
    原厂镜像上也会报 `padded data exceeds file size`。补零不改变任何 part 内容或
    签名（超出的只是容器外的填充），但让 G5 能在产物上真正跑出 VALID。
    """
    sys.path.insert(0, str(signer))
    import sign_mtk_cert as S

    end = 0
    for _i, _o, doff, _n, hdr in S.parse_part_headers(bytes(img)):
        end = max(end, doff + hdr.padded_data_size())
    added = end - len(img)
    if added > 0:
        img.extend(bytes(added))
        return added
    return 0


def rehash_override(img: bytearray, signer: Path, keep_size: int,
                   base: bytes | None = None) -> tuple[bytearray, dict]:
    """把**每个被改动过的图像 part** 的两个摘要写进**它自己** CERT2 的 hash-override 块。

    旧版只处理第一个 CERT2 之前的最后一个图像 part（= lk）——对只改 lk 载荷的谱系
    恰好够用；rominfo 的 bl2_ext 站点一进来就露馅：bl2_ext 有自己的 cert1/cert2 对，
    不更新它 ⇒ `verify_mtk_image --all` 4/4 里那 1 个 INVALID。现在按「基座 vs 当前」
    逐 part 比对头块+数据，只给**字节变了**的 part 重写 override（没变的 part 签名
    原样有效，重签足迹也最小）。

    不需要私钥：MTK CERT2 的 data 段允许在已签名的 SEQUENCE 之外挂 `0xA0` 覆盖块
    （`sign_mtk_cert.build_hash_override_block`），签名只覆盖原 SEQUENCE，校验器
    读到的是覆盖块里的新摘要。已有覆盖块的（rev64c 谱系）就地改值，不再追加。

    插入型 override 会平移其后的所有 part ⇒ 三元组**从后往前**处理：先算后面的
    part，再处理前面的，前面的插入不会让后面已写好的坐标失效。

    `base=None`（builds/trampoline.py 的既有调用口径）= 旧行为不变：只重签第一个
    图像 part（蹦床产物只改 lk，且 docs 里钉的历史 sha 就是这个口径）。

    末了把镜像**裁回原尺寸**（只裁全零尾巴），保证分区大小不变。
    """
    sys.path.insert(0, str(signer))
    import sign_mtk_cert as S

    base_parts: dict = {}
    if base is not None:
        for _idx, off, doff, _nxt, hdr in S.parse_part_headers(base):
            base_parts.setdefault(hdr.name, (off, doff, hdr))

    triples = _image_triples(bytes(img), signer)
    if base is None:
        triples = triples[:1]     # 旧口径（trampoline.py）：只处理第一个图像 part

    actions: list[str] = []
    hash_kind = "sha256"
    for target, cert2 in reversed(triples):
        t_idx, t_off, t_doff, _t_nxt, t_hdr = target
        c_idx, c_off, c_doff, _c_nxt, c_hdr = cert2
        if base is not None:
            b = base_parts.get(t_hdr.name)
            if b is not None and b[2].dsize == t_hdr.dsize:
                b_off, b_doff, b_hdr = b
                hdr_sz = t_hdr.hdr_sz or S.PART_HDR_SIZE
                if (bytes(img[t_off:t_off + hdr_sz]) == bytes(base[b_off:b_off + hdr_sz])
                        and bytes(img[t_doff:t_doff + t_hdr.padded_data_size()])
                        == bytes(base[b_doff:b_doff + b_hdr.padded_data_size()])):
                    continue          # 这个 part 没动：它的 cert1/cert2 原样有效，不碰

        der = bytes(img[c_doff:c_doff + c_hdr.dsize])
        hdr_sz = t_hdr.hdr_sz or S.PART_HDR_SIZE
        hdr_bytes = bytes(img[t_off:t_off + hdr_sz])
        data_bytes = bytes(img[t_doff:t_doff + t_hdr.padded_data_size()])

        bit, _ = S.find_oid_bitstring(der, S.OID_IMAGE_HEADER_HASH)
        hash_len = len(bit) - 1 if bit else 32
        h = hashlib.sha256 if hash_len == 32 else hashlib.sha384
        hash_kind = "sha256" if hash_len == 32 else "sha384"
        new_hdr, new_img = h(hdr_bytes).digest(), h(data_bytes).digest()

        if der[:1] == b"\xa0":                     # 已有覆盖块：就地改值（不增长）
            for oid, dig in ((S.OID_IMAGE_HEADER_HASH, new_hdr), (S.OID_IMAGE_HASH, new_img)):
                bs, _ = S.find_oid_bitstring(der, oid)
                pos = der.find(bs)
                img[c_doff + pos:c_doff + pos + 1 + len(dig)] = bytes([0]) + dig
            actions.append("%s:patch-existing-override" % t_hdr.name)
        else:                                      # stock：新建覆盖块（CERT2 会长大）
            insert = S.build_hash_override_block(new_hdr, new_img)
            new_blob = insert + der
            img = bytearray(S.replace_cert2_blob(bytes(img), c_doff, c_off, c_hdr, new_blob))
            actions.append("%s:insert-override" % t_hdr.name)

    if not actions:
        actions.append("none（没有任何图像 part 与基座不同）")
    info = {"mode": " ".join(actions), "hash": hash_kind, "hdr": "", "img": "",
            "size_before": keep_size, "size_after": len(img)}
    if len(img) > keep_size:
        tail = bytes(img[keep_size:])
        if tail.strip(b"\x00"):
            # Base 的容器正好收在文件尾（例如 xaga：最后一段 lk_main_dtb 之后没有任何
            # 零填充），插入的 override 让容器合法地变长，没有"尾巴"可裁。这不是错：
            # 镜像只需 <= 分区大小，且 add-only superset 闸门本来就按 dsize 比对 part
            # 链（允许 CERT2 增长平移后段）。保持增长，调用方会用**实际**镜像重算
            # container_end / 追加区坐标。
            info["grown"] = len(img) - keep_size
        else:
            img = img[:keep_size]
            info["trimmed"] = len(tail)
    elif len(img) < keep_size:
        img = img + bytes(keep_size - len(img))
        info["padded"] = keep_size - len(img)
    info["size_after"] = len(img)
    return img, info


def _parts_by_name(blob: bytes) -> dict:
    """{name: (off, data_off, hdr)} —— 同名 part（cert1/cert2 会重复出现）取第一个。"""
    out = {}
    for pt in parse_mtk_parts(blob):
        out.setdefault(pt.name, (pt.header_off, pt.data_off, pt))
    return out


def patch_write_off(pt: dict, blob: bytes) -> tuple[int, str]:
    """一条 [[patch]] 的写入坐标解析（2026-12-23 rominfo 迁移补的换算）。

    主键 = `container + body_off`（重签只挪 file，不动 body 偏移——profiles/z8.toml
    的坐标纪律原文），换了基座也成立；没有 container 的补丁（fb_gate 这种 lk 载荷内的）
    沿用 `file` 老口径：file 只对 stock 基座成立，lk part 排在第一个 cert2 之前不会被平移。
    """
    cont = pt.get("container")
    body = pt.get("body_off")
    if cont is not None and body is not None:
        ent = _parts_by_name(blob).get(cont)
        if ent is None:
            raise KeyError("补丁 %s 的 container %r 在镜像里不存在"
                           % (pt.get("name", "?"), cont))
        return ent[1] + int(body), "container+body_off"
    f = pt["file"]
    off = int(str(f), 16) if isinstance(f, str) else int(f)
    return off, "file"


def apply_patches(img: bytearray, prof: dict, skip: bool = False,
                  selected: list[str] | None = None,
                  base_is_stock: bool | None = None) -> tuple[int, list]:
    """增量①（forge）：profile 的 `[[patch]]` —— `file` 处必须等于 `expect_bytes` 才写 `write_bytes`。

    `expect` 不符 ⇒ REFUSE 并打印实得字节（防"我以为这里还是原值"）。`--skip-patch` 只跳过写入，
    仍会打印每条补丁的 expect/实得，便于诊断。

    P3（新字节落地）：只查"原字节匹配"是不够的 —— 写完必须**回读**，确认那里真的是新的那几字节；
    另外 write/expect 长度不等当场拒（半覆盖 = 残字，不是补丁）。回读结果连同坐标返回给
    `verify_patch_sites()`，落盘后再从盘上核一遍。

    坐标（2026-12-23 rominfo 迁移补的换算）：有 `container+body_off` 的补丁按**主键**换算
    （重签只挪 file，不动 body 偏移——profiles/z8.toml 的坐标纪律原文），并打印相对声明
    `file` 的漂移；**stock 基座上漂移必须为 0**（g_rominfo R3 同款判据）。没有 container
    的补丁（fb_gate 这种 lk 载荷内的）沿用 `file` 老口径——lk part 排在第一个 cert2 之前，
    insert-override 永远平移不到它。
    """
    n, applied = 0, []
    is_stock = (
        bool(base_is_stock)
        if base_is_stock is not None
        else (hashlib.sha256(bytes(img)).hexdigest() == prof["image"]["sha256"])
    )
    wg_enabled = bool((prof.get("features") or {}).get("write_guard", True))
    for pt in prof.get("patch", []):
        if pt.get("feature") == "write_guard" and not wg_enabled:
            print("   patch %-8s 跳过：feature=write_guard 已关闭" % pt.get("name", "?"))
            continue
        need = pt.get("requires")
        if need and selected is not None and need not in selected:
            print("   patch %-8s 跳过：requires=%s 未选中（此时该处应保持原值）"
                  % (pt.get("name", "?"), need))
            continue
        try:
            off, how = patch_write_off(pt, bytes(img))
        except KeyError as e:
            print("REFUSE: %s" % e)
            raise SystemExit(2)
        declared = pt.get("file")
        drift = None
        if declared is not None:
            d = int(str(declared), 16) if isinstance(declared, str) else int(declared)
            drift = off - d
            if is_stock and drift != 0:
                print("REFUSE: 补丁 %s 的 file 字段与实算不符（stock 基座漂 %+d）："
                      "实算 file 0x%X vs 声明 0x%X" % (pt.get("name", "?"), drift, off, d))
                raise SystemExit(2)
        exp = bytes.fromhex(pt["expect_bytes"])
        new = bytes.fromhex(pt["write_bytes"])
        if len(new) != len(exp):
            print("REFUSE: 补丁 %s 的 write_bytes %d B ≠ expect_bytes %d B —— "
                  "只覆盖前几字节不是补丁，是残字" % (pt.get("name", "?"), len(new), len(exp)))
            raise SystemExit(2)
        got = bytes(img[off:off + len(exp)])
        if got != exp:
            print("REFUSE: 补丁点原字节不符：%s @file 0x%X 期望 %s 实得 %s"
                  % (pt.get("name", "?"), off, exp.hex(), got.hex()))
            raise SystemExit(2)
        if skip:
            print("   patch %-8s file 0x%X 已符合 expect=%s（--skip-patch 不写，新字节断言未执行）"
                  % (pt.get("name", "?"), off, exp.hex()))
            continue
        img[off:off + len(new)] = new
        back = bytes(img[off:off + len(new)])
        if back != new:
            print("REFUSE: 补丁 %s @file 0x%X 写完回读 != write_bytes：期望 %s 实得 %s"
                  % (pt.get("name", "?"), off, new.hex(), back.hex()))
            raise SystemExit(3)
        applied.append((pt.get("name", "?"), off, new, pt))
        n += 1
        print("   patch %-8s file 0x%X %s → %s（回读 OK；坐标=%s%s）"
              % (pt.get("name", "?"), off, exp.hex(), new.hex(), how,
                 "，漂 %+d" % drift if drift else ""))
    return n, applied


def verify_patch_sites(blob: bytes, applied: list) -> list:
    """P3 第二段：**从盘上的产物**再回读每个补丁点，确认最终字节仍是 write_bytes。

    为什么写完立刻回读还不够：后面还有覆盖块重算、按原尺寸裁剪/补齐，以及**后一条补丁**和
    **重签平移**（insert-override 会让 cert2 之后的 part 整体后移）都可能动到这些字节 ——
    任何一条把新字节改回去，都只能在这一步被抓到。

    坐标：有 `container+body_off` 的补丁按**产物的** part 表重算；file 口径的补丁
    在 lk part 上原样回读（它排在第一个 cert2 之前，永不被平移）。
    """
    bad = []
    for name, off, new, pt in applied:
        try:
            reread_off, _how = patch_write_off(pt, blob)
        except KeyError as e:
            bad.append("补丁 %s 坐标重算失败：%s" % (name, e))
            continue
        got = blob[reread_off:reread_off + len(new)]
        if got != new:
            bad.append("补丁 %s @file 0x%X 期望新字节 %s 实得 %s"
                       % (name, reread_off, new.hex(), got.hex()))
    return bad


# ---------------------------------------------------------------- 钩点（动态 bl） --
BL_MASK, BL_OP = 0xFC000000, 0x94000000


def enc_bl(pc_bin: int, target_bin: int) -> bytes:
    """`bl` 编码（bin 坐标；两者都在同一 2 MiB 块里，位移一定装得下）。"""
    delta = target_bin - pc_bin
    if delta % 4:
        raise ValueError("bl 目标没 4 对齐：0x%X -> 0x%X" % (pc_bin, target_bin))
    imm = delta >> 2
    if not -(1 << 25) <= imm < (1 << 25):
        raise ValueError("bl 超出 ±128 MiB：0x%X -> 0x%X" % (pc_bin, target_bin))
    return struct.pack("<I", BL_OP | (imm & 0x03FFFFFF))


def dec_bl(word: int, pc_bin: int):
    if (word & BL_MASK) != BL_OP:
        return None, None
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return "bl", pc_bin + imm * 4


def apply_hooks(img: bytearray, prof: dict, selected: list, allocs: dict,
                mans: dict) -> list:
    """profile 里 `builder="module"` 的 [[trampoline]]：钩点原厂 `bl` 的目标改成"落点+home_off"。

    与 builds/trampoline.py 的分工：那边管 `core/trampoline/trampoline.S`（hello + flag 直通），
    这边管"蹦床在模块 blob 里、偏移固定"的那些——目标随落点动，只能按分配结果动态发射。

    四段判据（缺一条就 REFUSE，一个字节都不写）：
      ① 站点原字节 == expect_bytes；② 原指令必须是 `bl` 且目标 == 声明的 target；
      ③ home_off 必须等于该模块发射器报的蹦床偏移（防 profile 与生成器各写一套）；
      ④ 写完回读：仍是 bl，且目标 == 算出来的那个。
    """
    out = []
    for t in prof.get("trampoline", []):
        if t.get("builder", "self") != "module":
            continue
        name = t.get("name", "?")
        owner = t.get("owner")
        if owner not in (selected or []):
            print("   hook %-10s 跳过：宿主模块 %r 未选中" % (name, owner))
            continue
        if owner not in allocs or allocs[owner][0] is None:
            print("REFUSE: hook %s 的宿主模块 %r 没有落点（claims 分配不到）" % (name, owner))
            raise SystemExit(2)
        start = int(allocs[owner][0])
        home_off = int(t["home_off"])
        man = mans.get(owner) or {}
        lay = man.get("_layout") or {}
        if lay.get("tramp") is not None and int(lay["tramp"]) != home_off:
            print("REFUSE: hook %s 的 home_off 0x%X 与 %s 发射器报的蹦床偏移 0x%X 不一致"
                  % (name, home_off, owner, int(lay["tramp"])))
            raise SystemExit(2)
        site = int(t["site_bin"])
        off = PAYLOAD_FILE_OFF + site
        exp = bytes.fromhex(t["expect_bytes"])
        got = bytes(img[off:off + len(exp)])
        if got != exp:
            print("REFUSE: hook %s 站点 bin 0x%X 原字节不符：期望 %s 实得 %s"
                  % (name, site, exp.hex(), got.hex()))
            raise SystemExit(2)
        kind, old_tgt = dec_bl(struct.unpack("<I", exp)[0], site)
        if kind != "bl" or old_tgt != int(t["target"]):
            print("REFUSE: hook %s 站点不是 bl→0x%X（解出 kind=%s target=%s）"
                  % (name, int(t["target"]), kind, old_tgt))
            raise SystemExit(2)
        target = start + home_off
        new = enc_bl(site, target)
        img[off:off + 4] = new
        k2, t2 = dec_bl(struct.unpack("<I", bytes(img[off:off + 4]))[0], site)
        if k2 != "bl" or t2 != target:
            print("REFUSE: hook %s 写完回读不是 bl→0x%X（实得 kind=%s target=%s）"
                  % (name, target, k2, t2))
            raise SystemExit(3)
        print("   hook %-10s file 0x%X %s → bl→bin 0x%X（落点 0x%X + 0x%X；回读 OK）"
              % (name, off, exp.hex(), target, start, home_off))
        # 交给 P3 第二段：从盘上的产物再回读一次（file 口径坐标）
        out.append((name, off, new, {"name": name, "file": hex(off)}))
    return out


def append_offset(ap: dict, key: str) -> int:
    """profile 的 [[append]] 里坐标/长度的解析（允许 0x 前缀的字符串或整数）。"""
    v = ap[key]
    return int(str(v), 16) if isinstance(v, str) else int(v)


def apply_appends(img: bytearray, prof: dict, ctr_end: int | None) -> list:
    """profile 的 `[[append]]`：把**容器之外**的一段字节追加进镜像（与刷新件同一次落地）。

    为什么需要这个载具（而不是把载荷塞进 lk 载荷里的空洞）：
      fbui 载荷 8 KB 量级，而 lk 载荷的空洞实测只有 1.2 KB（见 docs/REPORT-fbauto）；
      容器**外**的字节不受签名覆盖（verify_mtk_image 只走 part 链表），因此"只增不减"
      与 4/4 都能同时成立。

    四条判据（缺一条就 REFUSE，一个字节都不写）：
      ① 落点必须 ≥ 容器尾（`SLOT.container_end` 从**这份基座**算出来）；
      ② 源文件 sha256 必须等于 profile 声明的 `sha256`（点名的就是这一份）；
      ③ `size` ≥ 源长度（声明区必须装得下）；
      ④ 若落点与基座已有字节重叠，那一段必须**全零**（不许覆盖任何现役字节）。
    """
    out = []
    for i, ap in enumerate(prof.get("append", [])):
        name = ap.get("name") or ("append%d" % i)
        src = norm_path(str(ap["src"]))
        if not src.exists():
            print("REFUSE: [[append]] %s 的源文件不存在：%s" % (name, src))
            raise SystemExit(2)
        data = src.read_bytes()
        want = str(ap.get("sha256", "")).strip().lower()
        got = hashlib.sha256(data).hexdigest()
        if not want:
            print("REFUSE: [[append]] %s 没有声明 sha256 —— 追加的到底是哪一份无从核对" % name)
            raise SystemExit(2)
        if got != want:
            print("REFUSE: [[append]] %s 源文件 sha256 不符：期望 %s 实得 %s" % (name, want, got))
            raise SystemExit(2)
        off = append_offset(ap, "offset")
        size = append_offset(ap, "size")
        if size < len(data):
            print("REFUSE: [[append]] %s 的 size %d < 源长度 %d（声明区装不下）" % (name, size, len(data)))
            raise SystemExit(2)
        if ctr_end is None:
            print("REFUSE: [[append]] %s 拿不到容器尾（基座不是 MTK 容器？）—— 落点无法判" % name)
            raise SystemExit(2)
        if off < ctr_end:
            print("REFUSE: [[append]] %s 落点 0x%X < 容器尾 0x%X —— 追加区不许压进签名覆盖范围"
                  % (name, off, ctr_end))
            raise SystemExit(2)
        # 分区上限：本轮零设备，读不到 lk_b 真实尺寸；用 profile 里"真机证过可写的最远处"
        # （探针环 0x604000 / FKU1 环 0x606000 之前）当上界，宁紧不松。
        lim = prof.get("image", {}).get("append_limit")
        if lim is not None:
            lim = int(str(lim), 16) if isinstance(lim, str) else int(lim)
            if off + size > lim:
                print("REFUSE: [[append]] %s 区间 0x%X..0x%X 越过 append_limit 0x%X"
                      % (name, off, off + size, lim))
                raise SystemExit(2)
        if off < len(img):
            seg = bytes(img[off:off + size])
            if seg.strip(bytes(1)):
                print("REFUSE: [[append]] %s 落点 0x%X 覆盖到基座的非零字节（基座该段非全零）"
                      % (name, off))
                raise SystemExit(2)
        if len(img) < off:
            img += bytes(off - len(img))
        img[off:off + size] = bytes(size)
        img[off:off + len(data)] = data
        out.append((name, off, size, len(data), got))
        print("APPEND %-9s file 0x%X..0x%X（源 %d B，声明区 %d B）sha256=%s 容器尾 0x%X"
              % (name, off, off + size, len(data), size, got[:16], ctr_end))
    return out


def verify_appends(blob: bytes, appended: list) -> list:
    """P4 第二段：从**盘上的产物**回读追加区，逐件比 sha（"写进去了"只认回读）。"""
    bad = []
    for name, off, _size, n, sha in appended:
        got = hashlib.sha256(blob[off:off + n]).hexdigest()
        if got != sha:
            bad.append("追加区 %s @file 0x%X 回读 sha256 %s ≠ 源 %s" % (name, off, got[:16], sha[:16]))
    return bad


def _is_z8_profile(prof: dict | None) -> bool:
    if not isinstance(prof, dict):
        return True
    dev = prof.get("device")
    if isinstance(dev, dict) and dev.get("vendor") and dev.get("device"):
        return str(dev["vendor"]).strip().lower() == "vivo" and str(dev["device"]).strip().lower() == "iqoo-z8"
    return True


def gate_g2(img: bytes, base: bytes, prof: dict | None = None) -> tuple[str, str]:
    """增量②（forge）：G2 判据 = Z8 OS5 产物 file 0xE244 **必须**是 nop（0xD503201F，LE 字节 1f2003d5）。

    对非 Z8 新机型（且未声明 [gates].g2_file_off / 未打 0xE244 补丁）：Z8 专用坐标 0xE244 不适用，返回 N/A。
    正控制：基座该处必须是 `61000054`（stock 的 b.ne）或已是 `1f2003d5`（谱系已是 nop）；
    两者都不是 ⇒ UNKNOWN（默认计入红），须 `--allow-skip G2` 才放行。
    """
    gates_sec = (prof or {}).get("gates") if isinstance(prof, dict) else None
    custom_off = None
    if isinstance(gates_sec, dict) and gates_sec.get("g2_file_off") is not None:
        raw_off = gates_sec["g2_file_off"]
        custom_off = int(str(raw_off), 0) if isinstance(raw_off, str) else int(raw_off)

    if custom_off is None and not _is_z8_profile(prof):
        patches = (prof or {}).get("patch") or []
        touches_z8_g2 = any(
            isinstance(pt, dict) and (pt.get("file") == 0xE244 or pt.get("body_off") == 0xE044)
            for pt in patches
        )
        if not touches_z8_g2:
            return GATE_NA, "非 Z8 机型且 profile 未声明 [gates].g2_file_off，Z8 专用 0xE244 坐标不适用"

    off = custom_off if custom_off is not None else 0xE244
    if len(base) < off + 4 or len(img) < off + 4:
        return GATE_UNKNOWN, ("镜像长度不足以检查 file 0x%X（UNKNOWN ≠ PASS）" % off)
    prod = img[off:off + 4].hex()
    stock = base[off:off + 4].hex()
    applicable = stock in ("61000054", "1f2003d5")
    if not applicable:
        return GATE_UNKNOWN, ("产物 %s；基座 0x%X=%s 既不是 b.ne 也不是 nop，本坐标不适用"
                              "（UNKNOWN ≠ PASS）" % (prod, off, stock))
    if prod == "1f2003d5":
        return GATE_PASS, "产物 file 0x%X = %s（要求 1f2003d5；基座 %s）" % (off, prod, stock)
    return GATE_RED, "产物 file 0x%X = %s（要求 1f2003d5；基座 %s）" % (off, prod, stock)


def rehash_inplace(img: bytearray, signer: Path, keep_size: int) -> tuple[bytearray, dict]:
    """旧法（--cert-mode inplace）：直接改 CERT2 签名覆盖范围内的两个摘要。

    对没有覆盖块的 stock 镜像会**破坏 CERT2 签名**（这是 `docs/EVID-20261225-signing.md` 的结论）；
    只在需要复现旧产物/做对照时使用。
    """
    sys.path.insert(0, str(signer))
    import sign_mtk_cert as S
    parts = S.parse_part_headers(bytes(img))
    c2 = next(p for p in parts if p[4].img_type == S.IMG_TYPE_CERT2)
    c_idx, c_off, c_blob_off, c_next, c_hdr = c2
    der = bytes(img[c_blob_off:c_blob_off + c_hdr.dsize])
    target = None
    for p in parts:
        if p[1] < c_off and (p[4].img_type & 0xff000000) != S.IMG_TYPE_GROUP_CERT:
            target = p
    t_idx, t_off, t_data_off, t_next, t_hdr = target
    hdr_sz = t_hdr.hdr_sz or S.PART_HDR_SIZE
    h = hashlib.sha256
    new_hdr = h(bytes(img[t_off:t_off + hdr_sz])).digest()
    new_img = h(bytes(img[t_data_off:t_data_off + t_hdr.padded_data_size()])).digest()
    for oid, dig in ((S.OID_IMAGE_HEADER_HASH, new_hdr), (S.OID_IMAGE_HASH, new_img)):
        bs, _ = S.find_oid_bitstring(der, oid)
        pos = der.find(bs)
        img[c_blob_off + pos:c_blob_off + pos + 1 + len(dig)] = bytes([0]) + dig
    return img, {"mode": "inplace", "hash": "sha256", "hdr": new_hdr.hex(),
                 "img": new_img.hex(), "size_before": keep_size, "size_after": len(img)}


def part_signature(data: bytes, signer: Path) -> list | None:
    """每个 MTK part 的 (off, dsize, sha256(part 头块), sha256(数据)) —— 判断"这次改动碰没碰容器"。

    为什么需要它：槽在容器**外**（见 builds/slot.py），容器里一个已签字节都没变。
    这时重算 CERT2 摘要不仅无意义，还要平白写一次签名块（多一次把自己搞坏的机会）。
    判据是"part 头与数据摘要逐个相同"，不是"我以为槽在容器外"。
    """
    sys.path.insert(0, str(signer))
    import sign_mtk_cert as S
    out = []
    for idx, off, doff, nxt, hdr in S.parse_part_headers(data):
        out.append((off, hdr.dsize,
                    hashlib.sha256(data[off:off + S.PART_HDR_SIZE]).hexdigest(),
                    hashlib.sha256(data[doff:doff + hdr.dsize]).hexdigest()))
    return out


def _slot_body_from_source(label: str, man: dict, params: dict) -> bytes:
    """槽模块的"源码 + 常量表"汇编（**唯一**从 consts 读地址的地方之一，另一处是 gen_asm.py）。

    body 的形态由模块决定（位置、标签、数据交错），所以走 `body_asm.assemble()` 的按位置路径，
    不用本文件上面那个"代码在前、.asciz 搬到尾部"的 `assemble()`。
    `params` 来自 profile 的 `[slot.body_params]`（负控制要用：N96 改 modes[2].len、N97 nop 拟合块）。
    """
    import tomllib as _t
    mdir = Path(man["_dir"])
    consts = _t.loads((mdir / man["consts"]).read_text(encoding="utf-8"))
    tpl = (mdir / man["source"]).read_text(encoding="utf-8")
    import body_asm
    src = body_asm.expand(tpl, dict(addr=consts["addr"], text=consts.get("text", {})))
    blob = bytearray(body_asm.assemble(src, int(man["assemble_va"]), int(man["size"])))
    geom = consts.get("geom", {})
    if params.get("fit_nop"):
        off, n = int(geom["fit_off"]), int(geom["fit_n"] ) * 4
        blob[off:off + n] = bytes.fromhex("1f2003d5") * (n // 4)
        print("       body 参数 fit_nop：0x%X..0x%X 共 %d B 改 nop（负控制 N97）"
              % (off, off + n, n))
    want_len = int(params.get("modes2_len", 0x12))
    if want_len != 0x12:
        off = int(geom["modes_len_off"])
        old = blob[off]
        blob[off] = want_len & 0xFF
        print("       body 参数 modes2_len：body+0x%X %02X → %02X（负控制 N96）"
              % (off, old, want_len))
    return bytes(blob)


def gate_g1(base: bytes, prof: dict) -> tuple[bool, str]:
    got = hashlib.sha256(base).hexdigest()
    want = prof["image"]["sha256"]
    return got == want, "基座 sha256 %s（profile %s）" % (got[:16] + "…", want[:16] + "…")


def gate_g0_claims(base: bytes, claims: dict | None, claims_file: Path) -> tuple[str, str]:
    """P2（G0）：claims 的 `image_sha256` 必须等于**这份**基座实测 sha256。

    为什么必须比：claims 是地址权威 —— bin / allow_bin / 可执行洞都只在那一份基座上验过。
    Y37 那次假绿正是这么来的：profile 与基座对得上（G1 绿），但坐标来自 Z8 的 claims，
    于是 Z8 的 608 B stage1 被塞进 Y37 的 bin 0xA30，G1/G2/G5 全绿、exit 0。

    三态口径（P4）：没加载 claims（显式 `--claims <不存在>`，坐标全走 `--place`）⇒ N/A
    （问题不存在，不是"没验"）；加载了却没有 image_sha256 ⇒ UNKNOWN（默认计入红）。
    """
    actual = hashlib.sha256(base).hexdigest()
    if claims is None:
        return GATE_NA, ("未加载 claims（%s）：坐标不走 claims，本闸门无对象可比"
                         % str(claims_file))
    want = claims.get("image_sha256")
    if not want:
        return GATE_UNKNOWN, ("claims %s 没有 image_sha256 —— 基座一致性无从比对"
                              "（UNKNOWN ≠ PASS）" % strict_name(claims_file))
    # 多基座（2026-12-27，红队 B1）：`image_sha256_also` 列出**同样被这份台账认可**的另外几份
    # 基座。为什么不是"放宽"：每加一份都必须在 claims 里写明为什么（`image_sha256_also_note`），
    # 且该台账里的区间要在新基座上各测一次 —— 否则就是 Y37 那次假绿的翻版（坐标来自另一份基座）。
    also = claims.get("image_sha256_also") or []
    if not isinstance(also, list):
        return GATE_UNKNOWN, "claims.image_sha256_also 不是数组（UNKNOWN ≠ PASS）"
    if want != actual and actual not in also:
        return GATE_RED, ("claims 的基座不等：期望 %s（claims.image_sha256%s）实际 %s"
                          "（基座 %s 实测）"
                          % (want, "，另认可 %d 份" % len(also) if also else "",
                             actual, strict_name(claims_file)))
    tag = "（image_sha256_also 之一）" if actual != want else ""
    return GATE_PASS, "claims 认可这份基座 %s…%s" % (actual[:16], tag)


def strict_name(p: Path) -> str:
    try:
        return str(p.resolve().relative_to(ROOT))
    except Exception:
        return str(p)


def _scan_parts(tool: Path, img: Path) -> tuple[int, int, int, str]:
    """`verify_mtk_image.py --all <img>` → (VALID 数, INVALID 数, Image 行数, 全部输出)。"""
    r = subprocess.run([sys.executable, str(tool), "--all", str(img)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=300)
    txt = (r.stdout or "") + (r.stderr or "")
    return (len(re.findall(r"Result:\s*VALID", txt)),
            len(re.findall(r"Result:\s*INVALID", txt)),
            len(re.findall(r"^Image:\s", txt, re.M)), txt)


def _mtk_image_count(blob: bytes, signer: Path) -> int:
    """从镜像字节里**自己数**有多少个"图像 part"（不信验签工具的自我报告）。

    MTK part 链表里，组证书 part 的 img_type 最高字节是 0x02（`IMG_TYPE_GROUP_CERT = 0x02<<24`，
    CERT2 = 0x02000002）；剩下的才是 lk / bl2_ext / aee / lk_main_dtb 这种图像 part。
    实测 Z8 基座 4 个、Y37 基座 5 个（与本仓库 docs 里的 4/5 一致）。
    换了机型若对不上 ⇒ G5 判红/UNKNOWN，让人来看 —— 方向是**闭合**，不是放行。
    """
    sys.path.insert(0, str(signer))
    import sign_mtk_cert as S
    return sum(1 for _i, _o, _d, _n, h in S.parse_part_headers(blob)
               if (h.img_type >> 24) != (S.IMG_TYPE_GROUP_CERT >> 24))


def _scan_parts_padded(tool: Path, blob: bytes, signer: Path) -> tuple[int, int, int, str]:
    """像 `_scan_parts` 那样跑验签器，但喂给它一份「尾部对齐过」的临时副本。

    有的原厂容器把文件尾停在最后一个 part 的 padded 尾之前（xaga 差 4 B），
    `verify_mtk_image.py` 会直接 `padded data exceeds file size` 判死 —— 那是
    封装尺寸问题，不是签名问题。补零只在临时副本里做（part 内容/签名一字未动），
    让"基座"这一侧也能给出真实的 part 数，否则 G5 永远只能 UNKNOWN/RED。
    """
    padded = bytearray(blob)
    pad_container_tail(padded, signer)
    with tempfile.NamedTemporaryFile(suffix=".img", delete=False) as tf:
        tf.write(bytes(padded))
        tmp = Path(tf.name)
    try:
        return _scan_parts(tool, tmp)
    finally:
        tmp.unlink(missing_ok=True)


def gate_g5(out_path: Path, signer: Path, base_path: Path | None = None,
            out_blob: bytes | None = None, base_blob: bytes | None = None) -> tuple[str, str]:
    """G5：产物每个 part 都必须验签 VALID，**且 part 数要三方对得上**。

    旧判据是 `VALID == 工具自己打印的 part 数` —— 那是自证：工具只解析出 1 个 part 也照样绿。
    现在要求三条同时成立（P4：核不了就 UNKNOWN-red，不许当绿）：
      ① 工具打印的 part 数 == 从镜像字节里数出来的图像 part 数（不信工具）；
      ② 「镜像字节里数出的图像 part 数」产物 == 基座（Z8=4、Y37=5 就是这么来的）；
      ③ VALID == part 数 且 INVALID == 0；基座那一侧自身也必须验签干净
         （工具只报得出 3/4 是合法的——原厂可以只给部分 part 上签，xaga 的
         lk_main_dtb 原厂就没签；但基座报出来的必须全 VALID、不能有 INVALID）。
    """
    tool = signer / "verify_mtk_image.py"
    if not tool.exists():
        return GATE_UNKNOWN, "找不到 %s：验签器不在，part 数与签名都无从核（UNKNOWN ≠ PASS）" % tool
    try:
        valid, bad, parts, _ = _scan_parts(tool, out_path)
        if base_path is None:
            bvalid, bbad, bparts = 0, 0, 0
        elif base_blob is not None:
            bvalid, bbad, bparts, _ = _scan_parts_padded(tool, base_blob, signer)
        else:
            bvalid, bbad, bparts, _ = _scan_parts(tool, base_path)
        o_cnt = _mtk_image_count(out_blob if out_blob is not None else out_path.read_bytes(), signer)
        b_cnt = (_mtk_image_count(base_blob if base_blob is not None else base_path.read_bytes(), signer)
                 if base_path is not None else 0)
    except Exception as e:
        return GATE_UNKNOWN, "G5 核不了：%s（UNKNOWN ≠ PASS）" % e
    if o_cnt == 0 or (base_path is not None and b_cnt == 0):
        return GATE_UNKNOWN, "从镜像字节里数不出图像 part（产物 %d / 基座 %d）（UNKNOWN ≠ PASS）" % (o_cnt, b_cnt)
    if parts != o_cnt:
        return GATE_RED, ("工具报 %d 个 part，镜像字节里数出 %d 个 —— 验签器与镜像不一致"
                          "（VALID=%d INVALID=%d）" % (parts, o_cnt, valid, bad))
    if base_path is not None and o_cnt != b_cnt:
        return GATE_RED, ("图像 part 数：产物 %d ≠ 基座 %d（丢/多 part）"
                          % (o_cnt, b_cnt))
    if base_path is not None and bparts > b_cnt:
        return GATE_RED, ("基座工具报 %d 个 part > 字节里数出 %d 个 —— 验签器与基座不一致"
                          % (bparts, b_cnt))
    if base_path is not None and (bbad != 0 or bvalid != bparts):
        return GATE_RED, ("基座自身验签不干净：VALID=%d/%d INVALID=%d"
                          % (bvalid, bparts, bbad))
    tail = ("未给基座：只做「工具 vs 镜像字节」的双向核对" if base_path is None
            else "基座 %d part，工具验到 %d 个全 VALID" % (b_cnt, bvalid))
    return (GATE_PASS if (valid == parts and bad == 0) else GATE_RED), \
           "verify_mtk_image --all → VALID=%d/%d INVALID=%d（镜像字节数出 %d；%s）" % (
               valid, parts, bad, o_cnt, tail)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="profile + 模块 → 镜像（唯一写者）")
    ap.add_argument("--profile", default=None,
                    help="profile TOML 路径（支持三层 extends 与旧扁平格式）")
    ap.add_argument("--device", default=None,
                    help="三层机型标识 <vendor>/<device>（如 vivo/iqoo-z8），与 --fw 配合替代 --profile")
    ap.add_argument("--fw", default=None,
                    help="固件版本名（如 os5-v24），与 --device 配合使用")
    ap.add_argument("--overlay", action="append", default=[], metavar="TOML",
                    help="可选本地自定义叠加层（可重复；支持相对路径、绝对路径或 ${LK_PRIVATE_DIR}/...）")
    ap.add_argument("--modules", nargs="?", const="", default="")
    wg_grp = ap.add_mutually_exclusive_group()
    wg_grp.add_argument("--write-guard", dest="write_guard", action="store_true", default=None,
                        help="强制启用 Block 3A POLICY 写保护守卫（覆盖 [features].write_guard）")
    wg_grp.add_argument("--no-write-guard", dest="write_guard", action="store_false",
                        help="关闭 Block 3A 写保护守卫并清零 L1ApiTable CAP_WRITE_GUARD")
    ap.add_argument("--out", default=None,
                    help="输出镜像路径（省略时自动归档至 out/<vendor>/<device>/<fw>/lk-forged.img）")
    ap.add_argument("--base", "--stock", dest="base", default=None,
                    help="基座镜像路径（--stock 为别名；缺省用 profile.image.path）")
    ap.add_argument("--claims", default=None,
                    help="claims.json（缺省优先使用同目录 <fw>.claims.json 或 [firmware].claims）")
    ap.add_argument("--place", action="append", default=[], metavar="MOD=0xBIN",
                    help="显式落点（无 claims 的机型用）；必须同时给 --unverified-ok")
    ap.add_argument("--unverified-ok", action="store_true",
                    help="承认该落点未验证可执行（只许做流水线冒烟，镜像不得刷机）")
    ap.add_argument("--cert-mode", choices=("hash_override", "inplace"), default="hash_override",
                    help="hash_override=插/改 0xA0 覆盖块（默认，无需私钥）；inplace=改签名内摘要（旧法，会红）")
    ap.add_argument("--skip-patch", action="store_true", help="只校验 [[patch]] 的 expect，不写入")
    ap.add_argument("--expect-sha", default=None,
                    help="严格断言产物 sha256（不给则 expected_sha 仅作参考）")
    ap.add_argument("--slot", default=None,
                    help="profile 声明多个 [[slot]] 时按名字选一个（不给且多槽 ⇒ REFUSE：多解 = 无解）")
    ap.add_argument("--slot-body", default=None, metavar="PATH",
                    help="预构建的槽 body（如 OS3 的 stage2.bin）；与 carrier=partition_slot 的模块"
                         "二选一。body 走同一个 compose()，头字段一律从 profile 的 [[slot]] 来")
    ap.add_argument("--modules-root", default=None,
                    help="模块目录（默认 ROOT/modules）；只为在 scratch 里跑夹具模块，默认行为不变")
    ap.add_argument("--consts-file", action="append", default=[], metavar="MOD=PATH",
                    help="覆盖某个 generator 载具模块的 consts（如 bv=modules/bv/consts-armed.toml）；"
                         "常量表只有一份写者：默认就是 manifest 的 consts")
    ap.add_argument("--signer", default=None,
                    help="mtksign 目录（缺省读 LK_FORGE_MTKSIGN / LK_SIGNER_DIR；离线构建无需）")
    ap.add_argument("--sign-tool", default=None,
                    help="外部重签脚本（缺省读 LK_FORGE_SIGN_TOOL）。契约："
                         "`python <tool> <in.img> -o <out.img>`；用于 preloader "
                         "必须走 OEM legacy 重签的机型（如 xaga）：先由本工具产出"
                         "override 镜像，再交给它把每个 part 重新签好，G5 对重签产物验"
                         "签")
    ap.add_argument("--allow-skip", action="append", default=[], metavar="GATE",
                    help="把 UNKNOWN 状态的闸门显式放行（可重复，只认 %s）。默认一个都不放行 —— "
                         "SKIP 不是绿（P4）" % "/".join(GATE_IDS))
    a = ap.parse_args(argv)

    try:
        prof_path, prof, _entry = resolve_profile_spec(
            profile=a.profile,
            device=a.device,
            fw=a.fw,
            stock_path=a.base if (a.profile is None and a.device is None) else None,
        )
        _prof_doc, prof_chain = load_profile_with_meta(prof_path)
    except ProfileError as e:
        return refuse("profile 解析失败：%s" % e)
    if len(prof_chain) > 1:
        print("PROFILE  chain=%s" % " -> ".join(p.name for p in prof_chain))
    overlay_patch_names: set[str] = set()
    for ov in a.overlay:
        ov_path = norm_path(ov)
        if not ov_path.is_file():
            ov_path = ROOT / ov
        if not ov_path.is_file():
            return refuse("找不到 --overlay 文件 %r" % ov)
        ov_data = load_toml(ov_path)
        for p_item in ov_data.get("patch", []):
            if isinstance(p_item, dict) and "name" in p_item:
                overlay_patch_names.add(str(p_item["name"]))
        prof = merge_profile(prof, ov_data)
        print("OVERLAY  applied %s" % ov_path)
    try:
        work_slot, fallback_slot, write_guard_on = resolve_profile_policy(prof, a.write_guard)
    except Exception as e:
        return refuse("slot_policy / features 配置非法：%s" % e)
    prof, skipped_wg = synthesize_v24_patches(
        prof, work_slot, fallback_slot, write_guard_on, overlay_patch_names
    )
    print("SLOT-POLICY  work=%s  fallback=%s  write_guard=%s%s" % (
        work_slot, fallback_slot, "on" if write_guard_on else "off",
        "（跳过 %d 条 guard 补丁）" % skipped_wg if skipped_wg else "",
    ))
    mods = [m.strip() for m in a.modules.split(",") if m.strip()]
    signer = norm_path(a.signer) if a.signer else signer_dir()
    mods_root = norm_path(a.modules_root) if a.modules_root else (ROOT / "modules")

    allow_skip = {x.strip().upper() for x in a.allow_skip}
    unknown_skip = sorted(allow_skip - set(GATE_IDS))
    if unknown_skip:
        return refuse("--allow-skip 不认识 %s（只接受 %s；P1/P3 是硬判据，不许任何形式跳过）"
                      % (",".join(unknown_skip), "/".join(GATE_IDS)))
    gstates: dict[str, str] = {}          # 闸门名 → 状态（打印总判用）

    def gate(gid: str, state: str, why: str) -> bool:
        gstates[gid] = state
        return report(gid, state, why, allow_skip)

    # ---- 基座
    raw_base = a.base or prof["image"].get("path")
    if not raw_base:
        return refuse("profile 没写 image.path，也没给 --base/--stock —— 不知道拿哪份基座构建")
    base_path = norm_path(raw_base)
    if not base_path.exists():
        return refuse("找不到基座镜像 %r（给 --base/--stock 或用 profile.image.path）" % str(base_path))
    base = base_path.read_bytes()

    # ---- 架构防呆：拒绝把 AArch64 镜区补丁打进 ARMv7 (32-bit LK) 镜像
    dev_arch = str((prof.get("device") or {}).get("arch", "")).strip().lower()
    if dev_arch == "armv7":
        return refuse(
            "profile 声明 [device].arch='armv7'（32 位 LK）：当前镜区编排与 v24 补丁链仅支持 ARM64 LK2；"
            "ARMv7 设备请参考 docs/SLOT-C-GUIDE_zh-CN.md 的 C 槽区路线。"
        )
    try:
        base_lk = MtkLkImage(base, name=str(base_path))
        if base_lk.arch == "armv7":
            return refuse(
                f"检测到基座镜像为 {base_lk.arch_detail}：当前镜区编排与 v24 补丁链仅支持 ARM64 LK2，"
                "拒绝向 ARMv7 镜像写入 AArch64 补丁。请参考 docs/SLOT-C-GUIDE_zh-CN.md。"
            )
    except MtkImageError:
        pass

    ok, why = gate_g1(base, prof)
    if not gate("G1", GATE_PASS if ok else GATE_RED, why):
        return 3

    import plan as P
    P.set_modules_root(mods_root)          # 与 --modules-root 对齐（默认仍是 ROOT/modules）

    # ---- P2（G0）：claims 的 image_sha256 必须等于这份基座实测 sha256。
    # 优先级：1. 显式 --claims；2. profile [firmware].claims；3. 同目录 <fw>.claims.json；
    # 4. 根目录 build/claims.json（仅当旧扁平 profile 或该台账确实认可此三层 profile 的基座）。
    claims_file: Path | None = None
    if a.claims:
        claims_file = norm_path(a.claims)
    else:
        fw_sec = prof.get("firmware") if isinstance(prof.get("firmware"), dict) else {}
        declared_claims = fw_sec.get("claims") if isinstance(fw_sec, dict) else None
        if declared_claims:
            cand_decl = (prof_path.parent / str(declared_claims)).resolve()
            if not cand_decl.is_file():
                cand_decl = norm_path(str(declared_claims))
            if cand_decl.is_file():
                claims_file = cand_decl
        if claims_file is None:
            sibling_claims = prof_path.with_suffix(".claims.json")
            if sibling_claims.is_file():
                claims_file = sibling_claims
        if claims_file is None:
            global_claims = (ROOT / "build" / "claims.json") if (ROOT / "build" / "claims.json").exists() else (ROOT / "claims.json")
            if _entry.layout == "tiered":
                # 三层新机型若无同目录 <fw>.claims.json，不盲套 Z8 根目录 build/claims.json
                if global_claims.is_file():
                    try:
                        gdoc = json.loads(global_claims.read_text(encoding="utf-8"))
                        prof_sha = str((prof.get("image") or {}).get("sha256", "")).strip().lower()
                        g_allowed = {str(gdoc.get("image_sha256", "")).lower()} | {
                            str(x).lower() for x in (gdoc.get("image_sha256_also") or [])
                        }
                        if prof_sha and prof_sha in g_allowed:
                            claims_file = global_claims
                    except Exception:
                        pass
            else:
                claims_file = global_claims

    claims = None
    if claims_file is not None and claims_file.exists():
        try:
            claims = json.loads(claims_file.read_text(encoding="utf-8"))
            print("CLAIMS   %s" % strict_name(claims_file))
        except Exception as e:
            return refuse("读不了 claims %r：%s" % (str(claims_file), e))
    st0, why0 = gate_g0_claims(base, claims, claims_file or Path("<none>"))
    if st0 == GATE_NA:
        print("G0  %s : %s" % (GATE_NA, why0))     # 问题不存在（不是"没验"），不进闸门总判
        gstates["G0"] = GATE_NA
    elif not gate("G0", st0, why0):
        return 3

    # ---- 落点
    places = {}
    for spec in a.place:
        k, v = spec.split("=", 1)
        places[k.strip()] = int(v, 0)
    if places and not a.unverified_ok:
        return refuse("--place 需要同时给 --unverified-ok（承认未验证可执行）")

    import slot as SLOT
    mans = {mid: dict(load_toml(mods_root / mid / "manifest.toml"), _dir=str(mods_root / mid))
            for mid in mods}
    for spec in a.consts_file:
        k, _, v = spec.partition("=")
        k, v = k.strip(), v.strip()
        if k not in mans:
            return refuse("--consts-file 点名的模块 %r 不在本次 --modules 里" % k)
        if not (ROOT / v).exists() and not Path(v).exists():
            return refuse("--consts-file %s=%s：文件不存在" % (k, v))
        mans[k]["_consts_file_override"] = str(norm_path(v))
        print("CONSTS %-9s 用 %s（默认 %s）" % (k, v, mans[k].get("consts", "consts.toml")))
    sorted_mods = sorted(mods, key=lambda m: P.EXEC_ORDER.index(m) if m in P.EXEC_ORDER else 99)

    # ---- P1：needs / depends_on 强校验（判据函数**直接调 plan.py 的**：同一个函数，
    # 两侧不可能一个说绿一个说拒；缺哪个符号逐条列全）。放在任何写入/分配之前。
    problems = []
    for mid in sorted_mods:
        problems.extend(P.missing_needs(mid, mans[mid], prof))
    dep_bad = P.check_deps(sorted_mods, manifests={m: mans[m] for m in sorted_mods})
    if dep_bad:
        problems.append(dep_bad)
    if problems:
        print("REFUSE: %d 条依赖声明未满足 —— 拒绝构建（一个字节都没写）"
              "；判据与 builds/plan.py 的 missing_needs()/check_deps() 是同一份代码：" % len(problems))
        for x in problems:
            print("        └─ " + x)
        return 2

    allocs = {}
    if claims is not None and sorted_mods:
        out = []
        bad = P.alloc_bootstrap(sorted_mods, prof, claims, out)
        if bad:
            return refuse(bad)
        for x in out:
            allocs[x["id"]] = (x["start"], x["size"], x.get("region_end"))
    # 老 schema 的 profile 用 [cave]{bin,end}（新三层 schema 可用 [[cave]] 列表）；
    # 若 --place 的落点落在这个洞里，就把 cave.end 当作清零/边界（v0 语义：先清零 [bin,end) 再写代码）。
    cave = prof.get("cave")
    if isinstance(cave, dict) and cave:
        cave_lo = int(str(cave.get("bin", "0x0")), 0)
        cave_hi = int(str(cave.get("end", "0x0")), 0)
    else:
        cave_lo = None
        cave_hi = None
    for mid, bin_ in places.items():
        r_end = cave_hi if (cave_lo is not None and cave_lo <= bin_ < cave_hi) else None
        allocs[mid] = (bin_, None, r_end)
        print("WARN 落点 %s=0x%X 由 --place 指定，**未验证可执行**（仅流水线冒烟；不得刷机）" % (mid, bin_))

    # ---- 载具 partition_slot：容器**之外**的分区槽（32 B STG2 头 + body）
    # 为什么在模块循环之前做：槽的落点不来自 claims/first-fit，而来自 profile 的 [[slot]]；
    # 而且"一个槽只能一份 body"这条约束必须先判，否则会先白写一堆模块再 REFUSE。
    slot_report = None
    img = bytearray(base)
    ctr_end = SLOT.container_end(base)          # 容器尾：从**这份基座镜像**的 part 链表算出来
    slot_allocs = []
    bad = P.alloc_slot(sorted_mods, prof, slot_allocs, slot_name=a.slot,
                       img_len=len(base), measured_end=ctr_end)
    if bad:
        return refuse(bad)
    payloads = [(x["id"], None, x) for x in slot_allocs]
    if a.slot_body:
        payloads.append(("--slot-body", norm_path(a.slot_body), None))
    if len(payloads) > 1:
        return refuse("一个槽只能装一份 body，本次有 %d 份：%s —— 多解 = 无解，不许取第一个候选"
                      % (len(payloads), ", ".join(p[0] for p in payloads)))
    if payloads:
        label, body_path, x = payloads[0]
        slots = SLOT.norm_slots(prof)
        slot, why = SLOT.pick_slot(slots, a.slot)
        if why:
            return refuse(why)
        if x is not None:                       # 模块路径：body = 模块产物
            man = dict(mans[label])
            man["_bin"] = None                  # 槽模块没有 bin 坐标（不许把它当镜像内落点用）
            if man.get("source") and man.get("consts"):
                # 源码 + 常量表路径（`modules/fbui-rev33c` 这种）：按位置汇编，**VA 必须显式声明**。
                # 为什么不能猜 VA：`adr`/`b` 的编码与 PC 有关，猜错一页就是错的机器码；
                # 而 `adrp`/数据引用更依赖它。所以没有 assemble_va 就拒绝，不接受"默认值"。
                if not man.get("assemble_va"):
                    return refuse("%s 声明了 source+consts 但没有 assemble_va："
                                  "槽 body 的运行期 VA 归外部装载器，本框架不替它猜" % label)
                _raw = prof.get("slot")
                if isinstance(_raw, list):                      # [[slot]] 是表数组
                    _raw = next((x for x in _raw
                                 if a.slot is None or x.get("name") == a.slot), {})
                params = (_raw or {}).get("body_params") or {}
                try:
                    body = _slot_body_from_source(label, man, params)
                except Exception as e:
                    return refuse("%s 组装失败：%s" % (label, e))
            elif man.get("source_bin"):
                try:
                    body = module_blob(label, man, prof)
                except Exception as e:
                    return refuse("%s 组装失败：%s" % (label, e))
            else:
                return refuse("%s 用 carrier=partition_slot 但既没有 source_bin 也没有 source+consts"
                              % label)
            if len(body) != int(man.get("size", len(body))):
                return refuse("%s body %d B ≠ manifest.size %d"
                              % (label, len(body), int(man.get("size", -1))))
        else:                                   # 预构建产物路径
            if not body_path.exists():
                return refuse("找不到 --slot-body %r" % str(body_path))
            body = body_path.read_bytes()
            label = "slot-body"
        # 构建期唯一权威：越界/压容器/body 上限/对齐，一次判完（与 plan 用同一判据，避免"计划过、装配没过"）
        bad = SLOT.check_placement(slot, SLOT.SLOT_HDR_LEN + len(body), len(base), ctr_end)
        if bad:
            return refuse(bad)
        blob = SLOT.compose(body, slot)
        f, win = slot["file"], slot["size"]
        img[f:f + win] = bytes(win)             # 先清窗口：旧载荷残留会让"逐字节等于产物"蒙对
        img[f:f + len(blob)] = blob
        h = slot["header"]
        slot_report = dict(name=slot["name"], file=f, window=win, body=len(body),
                           header=dict(h, size=len(body),
                                       crc32=int.from_bytes(blob[16:20], "little")))
        print("PUTSLOT %-9s file 0x%X..0x%X  头 32 B（magic=0x%08X ver=%d size=%d entry_off=%d "
              "crc32=0x%08X）+ body %d B  sha256=%s"
              % (label, f, f + len(blob), h["magic"], h["ver"], len(body), h["entry_off"],
                 slot_report["header"]["crc32"], len(body), hashlib.sha256(body).hexdigest()[:16]))
        print("       容器尾（镜像实测）0x%X ≤ 槽起 0x%X：槽在容器外；窗口 0x%X 内其余字节已清零"
              % (ctr_end or 0, f, win))

    # ---- 组装 + 注入
    hit = []
    for mid in mods:
        man = mans[mid]
        size = int(man.get("size", 0))
        if man.get("carrier") == "partition_slot":
            continue                            # 上面已按槽装载，不进 bin 坐标体系
        if size == 0 and man.get("carrier") == "none":
            print("SKIP %-9s 零字节模块（只声明闸门：%s）" % (mid, ",".join(man.get("gates", []))))
            continue
        if mid not in allocs:
            return refuse("%s 没有落点（claims 分配不到，也没给 --place）" % mid)
        bin_, asz, region_end = allocs[mid]
        man["_bin"] = bin_
        try:
            blob = module_blob(mid, man, prof, extra=_mod_syms(prof, allocs))
        except Exception as e:
            return refuse("%s 组装失败：%s" % (mid, e))
        if len(blob) != size:
            return refuse("%s 代码 %d B ≠ manifest.size %d" % (mid, len(blob), size))
        if asz is not None and len(blob) > asz:
            return refuse("%s 代码 %d B 超过分配 %d B" % (mid, len(blob), asz))
        # 清零范围 = 本模块自己的片；若它是该区间的最后一个模块，再清到区间尾（v0 语义）
        zero_to = bin_ + (asz or len(blob))
        if region_end and not any(o is not None and bin_ < o[0] < region_end
                                  for o in allocs.values()):
            zero_to = region_end
        img[PAYLOAD_FILE_OFF + bin_:PAYLOAD_FILE_OFF + zero_to] = bytes(zero_to - bin_)
        img[PAYLOAD_FILE_OFF + bin_:PAYLOAD_FILE_OFF + bin_ + len(blob)] = blob
        print("PUT  %-9s bin 0x%05X..0x%05X  %3d B  sha256=%s"
              % (mid, bin_, bin_ + len(blob), len(blob), hashlib.sha256(blob).hexdigest()[:16]))
        hit.append((mid, bin_, len(blob)))

    # ---- 增量①：[[patch]]（在摘要之前打，摘要才会覆盖到）
    base_is_stock = hashlib.sha256(base).hexdigest() == prof["image"]["sha256"]
    try:
        npatch, applied = apply_patches(
            img, prof, skip=a.skip_patch, selected=mods, base_is_stock=base_is_stock
        )
    except SystemExit as e:                    # 补丁判据自己的退出码（2=REFUSE / 3=红）原样上抛
        return int(e.code or 2)
    if npatch:
        print("PATCH 已应用 %d 条" % npatch)

    # ---- 钩点：[[trampoline]] builder="module"（目标 = 落点 + home_off，只能动态发射）
    try:
        hooks = apply_hooks(img, prof, mods, allocs, mans)
    except SystemExit as e:
        return int(e.code or 2)
    if hooks:
        applied = list(applied) + hooks
        print("HOOK  已重定向 %d 条（目标随落点算，写完即回读）" % len(hooks))

    # ---- 证书处理（不需要私钥）+ 落盘
    if not (signer / "sign_mtk_cert.py").exists():
        info = {
            "mode": "skip（未配置 mtksign：离线构建/验证无需 mtksign；实机刷写前请自备厂商重签工具）",
            "hash": "none",
            "hdr": "",
            "img": "",
            "size_before": len(base),
            "size_after": len(img),
        }
        print("HASH %s  size %d -> %d" % (info["mode"], info["size_before"], info["size_after"]))
    else:
        try:
            if a.cert_mode == "inplace":
                img, info = rehash_inplace(img, signer, len(base))
            elif slot_report is not None and (part_signature(bytes(img), signer)
                                             == part_signature(base, signer)):
                # 只有载具 partition_slot 会走到这里，且必须"容器逐 part 摘要未变"这一条为真：
                # 改的全在容器外 ⇒ 没有任何已签字节变化 ⇒ 不重算、不追加覆盖块（镜像与基座只差槽那一段）。
                # 其它载具（bootstrap/arena/download/...）永远走 rehash，行为一个字节都不动。
                n = len(part_signature(base, signer) or [])
                info = {"mode": "skip（只写槽）", "hash": "-", "hdr": "", "img": "",
                        "size_before": len(base), "size_after": len(base)}
                print("HASH skip（载具 partition_slot）：容器里 %d 个 MTK part 的头与数据摘要逐个未变；"
                      "槽在容器外，不重算 CERT2" % n)
            else:
                img, info = rehash_override(img, signer, len(base), base)
        except Exception as e:
            return refuse("证书摘要处理失败：%s" % e)
        print("HASH %s（%s）  size %d -> %d"
              % (info["mode"], info["hash"], info["size_before"], info["size_after"]))

    # ---- 追加区（容器之外；容器尾从这份产物重新算一遍，不用基座的值）
    try:
        appended = apply_appends(img, prof, SLOT.container_end(bytes(img)))
    except SystemExit as e:
        return int(e.code or 2)
    if (signer / "sign_mtk_cert.py").exists():
        try:
            padded = pad_container_tail(img, signer)
        except Exception as e:
            return refuse("容器尾对齐失败：%s" % e)
        if padded:
            print("PAD 容器尾补零 %d B（让验签器能读到末段 padded data）" % padded)

    if a.out:
        out = Path(a.out)
    else:
        out = default_artifact_dir(prof_path, prof, root=ROOT) / "lk-forged.img"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bytes(img))
    print("OUT  %s  %d B  sha256=%s" % (out, len(img), hashlib.sha256(bytes(img)).hexdigest()))

    # ---- P3 第二段：从**盘上产物**再回读每个补丁点（覆盖块重算/裁剪/后一条补丁改回去都在这里抓）
    site_bad = verify_patch_sites(out.read_bytes(), applied)
    if site_bad:
        print("P3  %s : 补丁新字节没落地（%d 条不符 / 共 %d 条已应用）"
              % (GATE_RED, len(site_bad), len(applied)))
        for x in site_bad:
            print("        └─ " + x)
        okp = False
    else:
        print("P3  %s : %d 条补丁点从盘上回读 == write_bytes%s"
              % (GATE_PASS, len(applied),
                 "（--skip-patch：一条都没写，本条没有条目可核）" if a.skip_patch else ""))
        okp = True

    # ---- P3b：盘上槽策略与 CAP_WRITE_GUARD 回读校验
    if not a.skip_patch:
        pol_bad = verify_post_build_policy(
            out.read_bytes(), applied, work_slot, fallback_slot, write_guard_on
        )
        if pol_bad:
            print("SLOT-CHECK  %s : 产物槽策略/能力位校验失败（%d 条）" % (GATE_RED, len(pol_bad)))
            for x in pol_bad:
                print("        └─ " + x)
            okp = False
        else:
            print("SLOT-CHECK  %s : work=%s fallback=%s CAP_WRITE_GUARD=%d 已从盘上回读确认" % (
                GATE_PASS, work_slot, fallback_slot, int(write_guard_on)
            ))

    # ---- P4：追加区回读（"写进去了"只认盘上的字节）
    app_bad = verify_appends(out.read_bytes(), appended)
    if app_bad:
        print("P4  %s : 追加区没落地（%d 条不符）" % (GATE_RED, len(app_bad)))
        for x in app_bad:
            print("        └─ " + x)
        okp = False
    elif appended:
        print("P4  %s : 追加区 %d 件从盘上回读 sha256 == 源（file 0x%X 起）"
              % (GATE_PASS, len(appended), appended[0][1]))

    # ---- 可选：外部 OEM 重签（preloader 只认厂商 legacy 签的机型，如 xaga）----
    # 本工具先把改动 part 的 CERT2 摘要写成 hash-override；有的 preloader 还会要求
    # 每个 sub-image 都有完整的厂商签名段，那就再接一段外部重签工具（它会把所有
    # part 重新签好）。G5 验的是**重签后**那份产物，因为那才是要刷进设备的字节。
    sign_raw = a.sign_tool or get_var("LK_FORGE_SIGN_TOOL", "") or ""
    g5_target: Path = out
    g5_blob: bytes = bytes(img)
    if sign_raw.strip():
        tool = norm_path(sign_raw.strip())
        if not tool.is_file():
            return refuse("--sign-tool / LK_FORGE_SIGN_TOOL 找不到：%s" % tool)
        signed = out.with_name(out.stem + "-signed" + out.suffix)
        r = subprocess.run(
            [sys.executable, str(tool), str(out), "-o", str(signed)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if r.returncode != 0 or not signed.is_file():
            tail = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()[-6:]
            print("SIGN  %s : %s 失败（exit=%d）" % (GATE_RED, tool.name, r.returncode))
            for x in tail:
                print("        " + x)
            return 3
        g5_target, g5_blob = signed, signed.read_bytes()
        print("SIGN  %s -> %s  %d B  sha256=%s" % (
            tool.name, signed.name, len(g5_blob), hashlib.sha256(g5_blob).hexdigest()))

    st5, why5 = gate_g5(g5_target, signer, base_path, out_blob=g5_blob, base_blob=base)
    ok5 = gate("G5", st5, why5)
    st2, why2 = gate_g2(bytes(img), base, prof)
    if st2 == GATE_NA:
        print("G2  %s : %s" % (GATE_NA, why2))
        gstates["G2"] = GATE_NA
        ok2 = True
    else:
        ok2 = gate("G2", st2, why2)

    # 增量③：expected_sha 只作参考；要严格就给 --expect-sha
    sha = hashlib.sha256(bytes(img)).hexdigest()
    ref = a.expect_sha or prof.get("module", {}).get("expected_sha")
    if ref:
        tag = "MATCH" if sha == ref else "MISMATCH（仅参考，不影响退出码）"
        print("EXPECT-SHA %s : %s" % (tag, ref))
        if a.expect_sha and sha != ref:
            print("GATES: %s EXPECT-SHA=RED" % gate_line(gstates, okp))
            return 3
    else:
        print("EXPECT-SHA （profile 未声明 expected_sha，跳过参考比对）")
    print("GATES: %s" % gate_line(gstates, okp))
    waived = [g for g in ("G0", "G1", "G2", "G5")
              if gstates.get(g) == GATE_UNKNOWN and g in allow_skip]
    if waived:
        print("ALLOW-SKIP 放行（不是通过）：%s —— 这些条件今天没验，记在账上" % ", ".join(waived))
    if slot_report:
        print("SLOT  %s file 0x%X..0x%X body %d B：判据见 gates/g_slot.py（本文件不给自己盖章）"
              % (slot_report["name"], slot_report["file"],
                 slot_report["file"] + slot_report["window"], slot_report["body"]))
    return 0 if (ok5 and ok2 and okp) else 3


if __name__ == "__main__":
    sys.exit(main())

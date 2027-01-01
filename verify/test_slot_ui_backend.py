#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify/test_slot_ui_backend.py -- offline gate for core/slot_ui.py.

The [slot_ui] backend decides which SLTX module a profile ships and whether
build-verify must demand the profile's fbui_pro symbol set.  This gate pins that
contract so a profile can never silently pick another device's slot module:

  T1  profiles/devices/xiaomi/xaga/fw/fix12.toml -> backend "fbui_xaga" and
      requires_fbui_symbols() == False.
  T2  profiles/z8-v24-public.toml -> backend "fbui_pro" and
      requires_fbui_symbols() == True.
  T3  A profile without [slot_ui] defaults to "fbui_pro".
  T4  Negative control: an unknown backend name raises SlotUiError (no silent
      fallback), and a non-table [slot_ui] does too.
  T5  The xaga backend builds one SLTX package whose body is byte-identical to
      core/fbui_xaga.build_fbui_xaga_module(work_slot) and whose header verifies.
  T6  Negative control: the xaga profile really does miss the fbui_pro symbols,
      so validate_profile() fails with require_fbui_syms=True and passes with
      False -- i.e. the flag this module drives is load bearing.

Usage:
    python verify/test_slot_ui_backend.py
Exit code 0 iff every case passes.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.fbui_xaga import build_fbui_xaga_module  # noqa: E402
from core.lkprofile import validate_profile  # noqa: E402
from core.profile_loader import load_profile  # noqa: E402
from core.slot_ui import (  # noqa: E402
    SlotUiError,
    build_artifacts,
    requires_fbui_symbols,
    resolve_slot_ui_backend,
)
from core.slotfmt import verify_slot_package  # noqa: E402

XAGA_PROFILE = ROOT / "profiles" / "devices" / "xiaomi" / "xaga" / "fw" / "fix12.toml"
Z8_PROFILE = ROOT / "profiles" / "z8-v24-public.toml"


def t1_xaga_backend() -> None:
    prof = load_profile(XAGA_PROFILE)
    backend = resolve_slot_ui_backend(prof)
    assert backend == "fbui_xaga", backend
    assert requires_fbui_symbols(backend) is False
    print("[PASS] T1 xaga profile -> backend fbui_xaga, no fbui symbol demand")


def t2_z8_backend() -> None:
    prof = load_profile(Z8_PROFILE)
    backend = resolve_slot_ui_backend(prof)
    assert backend == "fbui_pro", backend
    assert requires_fbui_symbols(backend) is True
    print("[PASS] T2 z8 profile -> backend fbui_pro, fbui symbols demanded")


def t3_default_backend() -> None:
    assert resolve_slot_ui_backend({}) == "fbui_pro"
    assert resolve_slot_ui_backend({"slot_ui": {}}) == "fbui_pro"
    assert resolve_slot_ui_backend({"slot_ui": {"backend": " FBUI_XAGA "}}) == "fbui_xaga"
    print("[PASS] T3 absent [slot_ui] defaults to fbui_pro (case/space tolerant)")


def t4_unknown_backend() -> None:
    for bad in ({"slot_ui": {"backend": "fbui_z8"}}, {"slot_ui": "fbui_xaga"}):
        try:
            resolve_slot_ui_backend(bad)
        except SlotUiError:
            continue
        raise AssertionError(f"bad [slot_ui] accepted: {bad!r}")
    try:
        requires_fbui_symbols("nope")
    except SlotUiError:
        pass
    else:
        raise AssertionError("requires_fbui_symbols accepted an unknown backend")
    print("[PASS] T4 unknown / malformed [slot_ui] rejected (no silent fallback)")


def t5_xaga_sltx() -> None:
    arts = build_artifacts("fbui_xaga", work_slot="lk_a")
    assert len(arts) == 1, arts
    art = arts[0]
    assert art.filename == "fbui_xaga.sltx", art.filename
    rep = verify_slot_package(art.data)
    assert rep["valid"], rep
    body = build_fbui_xaga_module("lk_a")
    assert rep["body"] == body, "SLTX body drifted from build_fbui_xaga_module()"
    print(f"[PASS] T5 fbui_xaga.sltx {len(art.data)} B (body {len(body)} B, SLTX valid)")


def t6_fbui_syms_load_bearing() -> None:
    prof = load_profile(XAGA_PROFILE)
    strict = validate_profile(prof, require_patches=False, require_fbui_syms=True)
    relaxed = validate_profile(prof, require_patches=False, require_fbui_syms=False)
    assert strict.missing_fbui_syms, "xaga unexpectedly satisfies fbui_pro symbols"
    assert strict.errors, "require_fbui_syms=True should refuse the xaga profile"
    assert not relaxed.errors, f"require_fbui_syms=False should accept it: {relaxed.errors}"
    # The relaxed path keeps reporting them as optional warnings only.
    assert relaxed.missing_fbui_syms == strict.missing_fbui_syms
    print(
        "[PASS] T6 fbui symbol demand is load bearing "
        f"({len(strict.missing_fbui_syms)} missing with require_fbui_syms=True -> "
        "refused; False -> accepted)"
    )


def main() -> int:
    cases = (
        t1_xaga_backend,
        t2_z8_backend,
        t3_default_backend,
        t4_unknown_backend,
        t5_xaga_sltx,
        t6_fbui_syms_load_bearing,
    )
    for fn in cases:
        fn()
    print(f"RESULT: PASS (slot_ui backend {len(cases)} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

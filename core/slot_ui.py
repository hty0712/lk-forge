#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core/slot_ui.py -- per-profile SLTX slot-UI backend registry.

A device profile names the slot module family that owns its screen through an
optional table:

    [slot_ui]
    backend = "fbui_pro"     # default: Z8-style ambient + AMBA asset + pro
    backend = "fbui_xaga"    # xaga (MT6895): stock boot-menu renderer

Both `port_wizard.py build-verify` (slot artifacts) and `slot_ctl.py
install-fbui` go through this registry so a profile never silently falls back to
another device's slot module.

Backends
--------
``fbui_pro``
    Compiles against the profile's ``fbui_pro`` symbol set
    (``FbuiProSymbols.from_profile``), so ``validate_profile(require_fbui_syms
    =True)`` stays mandatory.  Emits ``fbui_ambient.sltx`` +
    ``ambient_assets.amba`` + ``fbui_pro.sltx``.
``fbui_xaga``
    Self-contained PIC ARM64 module built by ``core/fbui_xaga.py``: it only
    uses the L1 API table (``gd_ptr`` / ``disp_update`` / ``ui_state``) and
    reads the stock boot-menu item table at runtime, so it needs **no**
    profile fbui symbols.  Emits ``fbui_xaga.sltx``.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from core.slotfmt import SLTX_MAX_BODY, pack_slot_module, verify_slot_package

DEFAULT_BACKEND = "fbui_pro"
BACKENDS = ("fbui_pro", "fbui_xaga")


class SlotUiError(ValueError):
    """Raised for an unusable [slot_ui] declaration or a failed module build."""


@dataclass(frozen=True)
class SlotUiArtifact:
    """One file produced for a slot-UI backend (already SLTX-verified)."""

    role: str
    filename: str
    data: bytes
    note: str


def resolve_slot_ui_backend(prof: dict) -> str:
    """Return the declared backend name (``DEFAULT_BACKEND`` when absent).

    Unknown names are rejected instead of silently picking the default: a wrong
    slot module would be staged into the work slot and executed at boot.
    """
    sec = prof.get("slot_ui") if isinstance(prof, dict) else None
    if sec is None:
        return DEFAULT_BACKEND
    if not isinstance(sec, dict):
        raise SlotUiError("[slot_ui] must be a table")
    raw = str(sec.get("backend", DEFAULT_BACKEND)).strip().lower()
    if raw not in BACKENDS:
        raise SlotUiError(
            f"[slot_ui].backend={raw!r} is not one of {list(BACKENDS)}"
        )
    return raw


def requires_fbui_symbols(backend: str) -> bool:
    """True when the backend compiles against the profile fbui_pro symbols."""
    if backend not in BACKENDS:
        raise SlotUiError(f"unknown slot UI backend {backend!r}")
    return backend == "fbui_pro"


def _verified_sltx(body: bytes, what: str) -> bytes:
    if len(body) > SLTX_MAX_BODY:
        raise SlotUiError(
            f"{what} body {len(body)} B exceeds SLTX_MAX_BODY {SLTX_MAX_BODY} B"
        )
    pkg = pack_slot_module(body)
    rep = verify_slot_package(pkg)
    if not rep["valid"]:
        raise SlotUiError(f"{what} SLTX self-verify failed: {rep['reason']}")
    return pkg


def build_primary_body(
    backend: str,
    *,
    work_slot: str,
    prof_path: Path | None = None,
    interactive_ms: int = 0,
) -> bytes:
    """Assemble the backend's primary PIC module body (pre-SLTX)."""
    if backend == "fbui_xaga":
        from core.fbui_xaga import build_fbui_xaga_module

        return build_fbui_xaga_module(work_slot)
    if backend == "fbui_pro":
        if prof_path is None:
            raise SlotUiError("backend 'fbui_pro' needs a profile path (symbols)")
        from core.fbui_pro import build_fbui_pro_module
        from core.fbui_pro_parts.symbols import FbuiProSymbols, SymbolConfigError

        try:
            syms = FbuiProSymbols.from_profile(prof_path)
        except SymbolConfigError as exc:
            raise SlotUiError(str(exc)) from exc
        return build_fbui_pro_module(
            interactive_ms=max(0, int(interactive_ms)),
            work_slot=work_slot,
            symbols=syms,
        )
    raise SlotUiError(f"unknown slot UI backend {backend!r}")


def build_primary_sltx(
    backend: str,
    *,
    work_slot: str,
    prof_path: Path | None = None,
    interactive_ms: int = 0,
) -> tuple[bytes, int]:
    """Return ``(sltx_bytes, body_len)`` for the backend's primary module."""
    body = build_primary_body(
        backend,
        work_slot=work_slot,
        prof_path=prof_path,
        interactive_ms=interactive_ms,
    )
    return _verified_sltx(body, backend), len(body)


def build_artifacts(
    backend: str,
    *,
    work_slot: str,
    prof_path: Path | None = None,
    interactive_ms: int = 0,
) -> list[SlotUiArtifact]:
    """Build every artifact a backend ships (SLTX packages + optional assets)."""
    if backend == "fbui_xaga":
        pkg, body_len = build_primary_sltx(
            backend, work_slot=work_slot, prof_path=prof_path
        )
        return [
            SlotUiArtifact(
                role="slot_fbui",
                filename="fbui_xaga.sltx",
                data=pkg,
                note=f"body {body_len} B, SLTX valid",
            )
        ]
    if backend == "fbui_pro":
        if prof_path is None:
            raise SlotUiError("backend 'fbui_pro' needs a profile path (symbols)")
        from core.fbui_ambient import (
            AMBIENT_ASSET_MAGIC,
            build_ambient_asset_blob,
            build_fbui_ambient_module,
            load_device_info_from_profile,
        )
        from core.fbui_pro_parts.symbols import FbuiProSymbols, SymbolConfigError

        try:
            syms = FbuiProSymbols.from_profile(prof_path)
            dev_info = load_device_info_from_profile(prof_path)
        except SymbolConfigError as exc:
            raise SlotUiError(str(exc)) from exc
        asset_off = int(dev_info["ambient_asset_off"])

        amb_body = build_fbui_ambient_module(
            interactive_ms=max(0, int(interactive_ms)),
            work_slot=work_slot,
            symbols=syms,
            device_model=str(dev_info["model"]),
            device_soc=str(dev_info["soc"]),
            asset_off=asset_off,
        )
        amb_pkg = _verified_sltx(amb_body, "fbui_ambient")

        amba_blob = build_ambient_asset_blob()
        if len(amba_blob) < 4 or int.from_bytes(amba_blob[:4], "little") != AMBIENT_ASSET_MAGIC:
            raise SlotUiError("AMBA asset pack missing magic header")

        pro_body = build_primary_body(
            backend, work_slot=work_slot, prof_path=prof_path
        )
        pro_pkg = _verified_sltx(pro_body, "fbui_pro")
        return [
            SlotUiArtifact(
                role="slot_ambient",
                filename="fbui_ambient.sltx",
                data=amb_pkg,
                note=f"body {len(amb_body)} B, SLTX valid",
            ),
            SlotUiArtifact(
                role="slot_amba_v2",
                filename="ambient_assets.amba",
                data=amba_blob,
                note="AMBA v2",
            ),
            SlotUiArtifact(
                role="slot_classic",
                filename="fbui_pro.sltx",
                data=pro_pkg,
                note=f"body {len(pro_body)} B, SLTX valid",
            ),
        ]
    raise SlotUiError(f"unknown slot UI backend {backend!r}")


__all__ = [
    "BACKENDS",
    "DEFAULT_BACKEND",
    "SlotUiArtifact",
    "SlotUiError",
    "build_artifacts",
    "build_primary_body",
    "build_primary_sltx",
    "requires_fbui_symbols",
    "resolve_slot_ui_backend",
]

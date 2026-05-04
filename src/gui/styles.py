from __future__ import annotations

from PyQt6.QtWidgets import QWidget

from .constants import ACCENT


def glass_style(border_color: str = ACCENT, alpha: int = 18) -> str:
    """Return a semi-transparent glass stylesheet."""
    return f"""
        background: rgba(13,17,23,{alpha});
        border: 1px solid {border_color}55;
        border-radius: 14px;
    """


def shadow(widget: QWidget, color: str = ACCENT, radius: int = 18, offset: int = 0):
    """No-op: shadows are disabled because they conflict with custom-painted widgets."""
    pass

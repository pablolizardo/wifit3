"""Wifit3's custom Textual themes."""
from textual.theme import Theme

from wifit3.ui.ansi_art import (
    THEME_BARS_PRIMARY_KEY, THEME_BARS_SECONDARY_KEY,
    THEME_TEXT_PRIMARY_KEY, THEME_TEXT_SECONDARY_KEY
)

def register_app_themes(app) -> None:
    for theme in custom_themes():
        app.register_theme(theme)


def custom_themes() -> list[Theme]:
    return [
        _claude_minimal(),
        _wifit3_green_dark(),
    ]


def _claude_minimal() -> Theme:
    """Warm, low-chrome palette: neutral text, one clay accent, muted status colours."""
    clay = "#d97757"
    return Theme(
        name="claude-minimal",
        dark=True,
        primary=clay,
        secondary="#b08968",
        accent=clay,
        foreground="#e6e1d6",
        background="#1b1a18",
        success="#8aa872",
        warning="#d9a35f",
        error="#cf6b5a",
        surface="#222019",
        panel="#2b2824",
        variables={
            "block-cursor-background": clay,
            "block-cursor-foreground": "#1b1a18",
            "block-cursor-text-style": "bold",
            "block-cursor-blurred-background": "#332c26",
            "block-cursor-blurred-foreground": "#e6e1d6",
            "block-hover-background": "#2b2824",
            "input-selection-background": "#4a3a2e",
            "screen-selection-background": "#4a3a2e",
            "footer-key-foreground": clay,
            "text-muted": "#8c8375",
            THEME_BARS_PRIMARY_KEY: clay,
            THEME_BARS_SECONDARY_KEY: "#a05a3f",
            THEME_TEXT_PRIMARY_KEY: "#f0ece3",
            THEME_TEXT_SECONDARY_KEY: "#8c8375",
        },
    )


def _wifit3_green_dark() -> Theme:
    return Theme(
        name="wifit3-green-dark",
        dark=True,
        primary="#00ff88",
        secondary="#00c8ff",
        accent="#00ff88",
        foreground="#d8ffe8",
        background="#050805",
        success="#00ff88",
        warning="#ffd75f",
        error="#cc6666",
        surface="#0b120b",
        panel="#101810",
        variables={
            "block-cursor-background": "#00ff88",
            "block-cursor-blurred-background": "#1f5f3f",
            "block-hover-background": "#163322",
            "input-selection-background": "#005f3a",
            "screen-selection-background": "#007a48",
            # Splash logo colors
            THEME_BARS_PRIMARY_KEY: "#00ff22",
            THEME_BARS_SECONDARY_KEY: "#008f22",
            THEME_TEXT_PRIMARY_KEY: "#f4fff8",
            THEME_TEXT_SECONDARY_KEY: "#7aa88a",
        },
    )

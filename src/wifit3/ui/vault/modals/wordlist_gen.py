import re
import time
from pathlib import Path
from typing import List, Optional

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label

from wifit3.crack import wordlist_gen
from wifit3.persist.config import Config

_SPLIT = re.compile(r"[,\n]+")
_SLUG = re.compile(r"[^a-z0-9]+")


def parse_keywords(text: str) -> List[str]:
    """Split the operator's free-text hints into individual keywords."""
    return [chunk.strip() for chunk in _SPLIT.split(text) if chunk.strip()]


def output_path(captures_dir: str, seed: str) -> Path:
    slug = _SLUG.sub("-", seed.lower()).strip("-") or "keywords"
    return Path(captures_dir) / f"wordlist-{slug}-{int(time.time())}.txt"


class WordlistGenModal(ModalScreen[Optional[str]]):
    """Generate a WPA wordlist from keyword hints for one network; dismisses with the file path."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    DEFAULT_CSS = """
    WordlistGenModal { align: center middle; }
    WordlistGenModal > Vertical {
        width: 76; height: auto; max-height: 90%;
        border: round $primary; background: $surface; padding: 1 2;
    }
    WordlistGenModal .hint { color: $text-muted; margin-bottom: 1; }
    WordlistGenModal Input { margin-bottom: 1; }
    WordlistGenModal #wordlist-gen-result { color: $success; margin-top: 1; }
    WordlistGenModal #wordlist-gen-buttons { height: auto; align-horizontal: right; margin-top: 1; }
    WordlistGenModal #wordlist-gen-buttons Button { margin-left: 1; }
    """

    def __init__(self, seed_ssid: Optional[str] = None) -> None:
        super().__init__()
        self._seed_ssid = seed_ssid or ""

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label("[b]Generate wordlist from keywords[/b]")
            yield Label("Words that describe the network: its name, the venue, the owner's world. "
                        "Comma- or line-separated.", classes="hint")
            yield Input(value=self._seed_ssid, placeholder="ENERGYM, gimnasio, pesas, gym, musculos",
                        id="wordlist-gen-keywords")
            yield Checkbox("Combine keyword pairs", value=True, compact=True, id="wordlist-gen-combine")
            yield Checkbox("Append years", value=True, compact=True, id="wordlist-gen-years")
            yield Label("", id="wordlist-gen-result")
            with Horizontal(id="wordlist-gen-buttons"):
                yield Button("Cancel", id="wordlist-gen-cancel")
                yield Button("Generate", variant="success", id="wordlist-gen-confirm")

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#wordlist-gen-cancel")
    def _cancel(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(None)

    @on(Button.Pressed, "#wordlist-gen-confirm")
    def _confirm(self, event: Button.Pressed) -> None:
        event.stop()
        keywords = parse_keywords(self.query_one("#wordlist-gen-keywords", Input).value)
        if not keywords:
            self.query_one("#wordlist-gen-result", Label).update("[$error]Enter at least one keyword.[/]")
            return
        self.query_one("#wordlist-gen-confirm", Button).disabled = True
        self._generate(
            keywords,
            self.query_one("#wordlist-gen-combine", Checkbox).value,
            self.query_one("#wordlist-gen-years", Checkbox).value,
        )

    @work(thread=True)
    def _generate(self, keywords: List[str], combine: bool, years: bool) -> None:
        path = output_path(Config.wordlists_dir, keywords[0])
        path.parent.mkdir(parents=True, exist_ok=True)
        count = wordlist_gen.write_wordlist(path, keywords, combine=combine, include_years=years)
        self.app.call_from_thread(self._done, str(path), count)

    def _done(self, path: str, count: int) -> None:
        self.query_one("#wordlist-gen-result", Label).update(
            f"Wrote {count:,} candidates to {Path(path).name}")
        self.dismiss(path)

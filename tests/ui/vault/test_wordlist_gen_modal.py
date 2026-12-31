from pathlib import Path

from textual.app import App, ComposeResult
from textual.widgets import Button, Input, Static

from wifit3.persist.config import Config
from wifit3.ui.vault.modals.wordlist_gen import WordlistGenModal, output_path, parse_keywords


def test_parse_keywords_splits_on_commas_and_newlines():
    assert parse_keywords("ENERGYM, gimnasio\npesas ,, gym") == ["ENERGYM", "gimnasio", "pesas", "gym"]
    assert parse_keywords("  \n , ") == []


def test_output_path_slugifies_the_seed():
    path = output_path("/caps", "ENERGYM 5G!")
    assert path.parent == Path("/caps")
    assert path.name.startswith("wordlist-energym-5g-") and path.suffix == ".txt"


class _Host(App):
    def compose(self) -> ComposeResult:
        yield Static("")


async def test_modal_generates_a_file_and_dismisses_with_its_path(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "wordlists_dir", str(tmp_path))
    result: dict = {}
    app = _Host()
    modal = WordlistGenModal("ENERGYM")
    async with app.run_test() as pilot:
        app.push_screen(modal, lambda path: result.update(path=path))
        await pilot.pause()
        modal.query_one("#wordlist-gen-keywords", Input).value = "ENERGYM, gimnasio, gym"
        modal.query_one("#wordlist-gen-confirm", Button).press()
        await pilot.pause()
        for _ in range(50):
            if "path" in result:
                break
            await pilot.pause(0.02)

    path = result.get("path")
    assert path and Path(path).is_file()
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    assert "Gimnasio123" in lines


async def test_modal_rejects_empty_keywords(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "wordlists_dir", str(tmp_path))
    result: dict = {}
    app = _Host()
    modal = WordlistGenModal()
    async with app.run_test() as pilot:
        app.push_screen(modal, lambda path: result.update(path=path))
        await pilot.pause()
        modal.query_one("#wordlist-gen-confirm", Button).press()
        await pilot.pause()
        assert "path" not in result     # no keywords: stays open, nothing written
        assert not list(tmp_path.iterdir())

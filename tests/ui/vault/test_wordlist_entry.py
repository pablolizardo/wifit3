"""The per-network wordlist generator entry points: the Vault button and the app's result handler."""
from types import SimpleNamespace
from unittest.mock import MagicMock

from wifit3.persist.config import Config
from wifit3.ui.app import WifiteApp
from wifit3.ui.screens.vault.item import _ApStatePanel
from wifit3.ui.vault.modals.wordlist_gen import WordlistGenModal


def test_wordlist_button_opens_generator_seeded_with_ssid():
    app = SimpleNamespace(push_screen=MagicMock(), _wordlist_generated=object())
    state = SimpleNamespace(ssids=[SimpleNamespace(displayed_ssid="ENERGYM")])
    panel = SimpleNamespace(app=app, _state=state)

    _ApStatePanel._generate_wordlist(panel)

    modal, callback = app.push_screen.call_args.args
    assert isinstance(modal, WordlistGenModal)
    assert modal._seed_ssid == "ENERGYM"
    assert callback is app._wordlist_generated


def test_generated_wordlist_is_added_to_both_crackers(monkeypatch):
    monkeypatch.setattr(Config, "cpu_crack", SimpleNamespace(wordlists=[]))
    monkeypatch.setattr(Config, "hashcat", SimpleNamespace(wordlists=[]))
    monkeypatch.setattr(Config, "save", classmethod(lambda cls: None))
    app = SimpleNamespace(notify=MagicMock())

    WifiteApp._wordlist_generated(app, "/caps/wordlist-energym.txt")
    WifiteApp._wordlist_generated(app, "/caps/wordlist-energym.txt")  # idempotent

    assert Config.cpu_crack.wordlists == ["/caps/wordlist-energym.txt"]
    assert Config.hashcat.wordlists == ["/caps/wordlist-energym.txt"]
    assert app.notify.call_count == 2


def test_generated_wordlist_cancelled_is_a_noop(monkeypatch):
    monkeypatch.setattr(Config, "cpu_crack", SimpleNamespace(wordlists=[]))
    monkeypatch.setattr(Config, "hashcat", SimpleNamespace(wordlists=[]))
    app = SimpleNamespace(notify=MagicMock())

    WifiteApp._wordlist_generated(app, None)

    assert Config.cpu_crack.wordlists == []
    app.notify.assert_not_called()

from collections.abc import Sequence
from typing import Optional

from rich.markup import escape
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label

from wifit3.persist.ap_state import DatedHashline
from wifit3.persist.config import Config, ConfigError
from wifit3.vault.tools.wpa_sec_api import WpaSecClient, WpaSecError

_OPT_IN_HINT = ("[dim]Uploads this AP's captured traffic to the third-party pool at "
                "wpa-sec.stanev.org. Only the traffic you are authorised to audit.[/dim]")
_KEY_HINT = "[dim]wpa-sec.stanev.org → Settings → your personal key[/dim]"


class WpaSecConfigModal(ModalScreen[dict]):
    """API key and opt-in consent for WPA-Sec jobs; dismisses with the job's ``config``, or None
    when cancelled. ``confirm_label`` "Save" only stores the key (Preferences), without launching."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    # CSS, not DEFAULT_CSS: the app's `Button { min-width: 12 }` outranks any DEFAULT_CSS rule.
    CSS = """
    #wpa-sec-reveal { min-width: 0; width: auto; }
    #wpa-sec-test { min-width: 0; width: auto; }
    """

    DEFAULT_CSS = """
    WpaSecConfigModal {
        align: center middle;
        background: rgba(0, 0, 0, 0.5);
    }
    #wpa-sec-dialog {
        width: 64;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        padding: 0 1;
        background: $surface;
        border: solid $primary;
    }
    #wpa-sec-body { height: auto; max-height: 1fr; }
    #wpa-sec-title { width: 1fr; text-align: center; text-style: bold; color: $accent; }
    #wpa-sec-dialog Horizontal { height: auto; }
    #wpa-sec-key-label { width: 1fr; }
    #wpa-sec-test-row { margin-top: 1; }
    #wpa-sec-test-result { width: 1fr; margin-left: 1; }
    .wpa-sec-hint { padding-left: 3; }
    #wpa-sec-buttons { align: right middle; }
    """

    def __init__(self, confirm_label: str = "Launch", bssid: Optional[str] = None,
                 probed_ssids: Sequence[str] = (), eap_identities: Sequence[str] = (),
                 hashlines: Sequence[DatedHashline] = (), capture_ids: Sequence[str] = ()) -> None:
        super().__init__()
        self._confirm_label = confirm_label

    def compose(self) -> ComposeResult:
        settings = Config.wpa_sec
        with Vertical(id="wpa-sec-dialog"):
            with VerticalScroll(id="wpa-sec-body"):
                yield Label("WPA-Sec", id="wpa-sec-title")
                yield Label(_OPT_IN_HINT, classes="wpa-sec-hint")
                with Horizontal():
                    yield Label("API key:", id="wpa-sec-key-label")
                    yield Button("reveal", compact=True, id="wpa-sec-reveal")
                yield Input(settings.api_key or "", password=True, id="wpa-sec-key")
                yield Label(_KEY_HINT, classes="wpa-sec-hint")
                with Horizontal(id="wpa-sec-test-row"):
                    yield Button("Test key", "primary", compact=True, id="wpa-sec-test")
                    yield Label("", id="wpa-sec-test-result")
                with Horizontal(id="wpa-sec-buttons"):
                    yield Button("Cancel", variant="error", id="wpa-sec-cancel")
                    yield Button(self._confirm_label, variant="success", id="wpa-sec-confirm")

    @on(Button.Pressed, "#wpa-sec-reveal")
    def _toggle_reveal(self, event: Button.Pressed) -> None:
        event.stop()
        key = self.query_one("#wpa-sec-key", Input)
        key.password = not key.password
        event.button.label = "reveal" if key.password else "hide"

    @on(Button.Pressed, "#wpa-sec-test")
    def _test_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        api_key = self.query_one("#wpa-sec-key", Input).value.strip()
        if not api_key:
            self.notify("Please provide the API key", severity="error")
            return
        self.query_one("#wpa-sec-test-result", Label).update("[dim]Connecting...[/dim]")
        self._test(api_key)

    @work(thread=True, exclusive=True, group="wpa-sec-test")
    def _test(self, api_key: str) -> None:
        try:
            WpaSecClient(api_key, Config.wpa_sec.url).check_key()
        except WpaSecError as e:
            self.app.call_from_thread(self._show_test_result, f"[$error]{escape(str(e))}[/]")
            return
        self.app.call_from_thread(self._show_test_result, "[$success]Key accepted[/]")

    def _show_test_result(self, markup: str) -> None:
        if self.is_attached:
            self.query_one("#wpa-sec-test-result", Label).update(markup)

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#wpa-sec-cancel")
    def _cancel(self, event: Button.Pressed) -> None:
        event.stop()
        self.action_cancel()

    @on(Button.Pressed, "#wpa-sec-confirm")
    def _confirm(self, event: Button.Pressed) -> None:
        event.stop()
        api_key = self.query_one("#wpa-sec-key", Input).value.strip()
        if not api_key:
            self.notify("Please provide the API key", severity="error")
            return
        Config.wpa_sec.enabled = True
        Config.wpa_sec.api_key = api_key
        try:
            Config.save()
        except ConfigError as e:
            self.notify(str(e), title="Config Error", severity="warning")
        self.dismiss({"confirmed": True})

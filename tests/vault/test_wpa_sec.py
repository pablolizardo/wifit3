import time
import urllib.error

import pytest

from wifit3.models import CaptureType, JobAction, JobState, PersistedCapture, ToolStatus
from wifit3.persist.config import Config
from wifit3.vault.tools import wpa_sec as ws
from wifit3.vault.tools import wpa_sec_api as api_module
from wifit3.vault.tools.wpa_sec import WpaSecTool
from wifit3.vault.tools.wpa_sec_api import (FoundPsk, WpaSecClient, WpaSecError, WpaSecUnreachable,
                                            submitted_before)

_BSSID = "aa:bb:cc:dd:ee:ff"


class FakeClient:
    """Scripted wpa-sec: ``found`` is what the next results() call returns."""

    def __init__(self, api_key: str = "", url: str = "") -> None:
        self.submitted: list[str] = []
        self.submit_message = "OK"
        self.submit_error: Exception | None = None
        self.results_error: Exception | None = None
        self.found: list[FoundPsk] = []

    def submit(self, pcap_path: str) -> str:
        if self.submit_error:
            raise self.submit_error
        self.submitted.append(pcap_path)
        return self.submit_message

    def results(self) -> list[FoundPsk]:
        if self.results_error:
            raise self.results_error
        return self.found

    def check_key(self) -> None:
        self.results()


@pytest.fixture
def client(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(ws, "WpaSecClient", lambda api_key, url: fake)
    monkeypatch.setattr(ws, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(Config.wpa_sec, "enabled", True)
    monkeypatch.setattr(Config.wpa_sec, "api_key", "my-key")
    monkeypatch.setattr(Config.wpa_sec, "url", "https://wpa-sec.stanev.org")
    return fake


def _capture(tmp_path, suffix=".pcap") -> PersistedCapture:
    path = tmp_path / f"test{suffix}"
    path.write_bytes(b"\xd4\xc3\xb2\xa1pcap-bytes")
    return PersistedCapture(type=CaptureType.HS, timestamp=0, path=str(path), bssid=_BSSID, ssid="test")


def _job(capture: PersistedCapture) -> JobState:
    return JobState(job_id="job", tool_name="wpa_sec", capture_path=capture.path,
                    hashlines_path=capture.path, status=ToolStatus.RUNNING, progress_msg="",
                    config={"confirmed": True})


def _poll_until(tool, job, predicate):
    result = None
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        result = tool.poll_status(job)
        if predicate(result):
            return result
        time.sleep(0.01)
    raise AssertionError(f"last result: {result}")


def test_matching_result_succeeds_with_its_key(client, tmp_path):
    tool, capture = WpaSecTool(), _capture(tmp_path)
    job = _job(capture)
    tool.launch(job, capture)
    client.found = [FoundPsk(bssid=_BSSID, essid="test", psk="secret-psk")]

    result = _poll_until(tool, job, lambda r: r.status != ToolStatus.RUNNING)

    assert (result.status, result.keys, result.percent) == (ToolStatus.SUCCESS, ("secret-psk",), 100.0)
    assert client.submitted == [str(capture.path)]
    assert job.tool_state["submitted"] is True


def test_no_match_keeps_waiting(client, tmp_path):
    tool, capture = WpaSecTool(), _capture(tmp_path)
    job = _job(capture)
    tool.launch(job, capture)
    client.found = [FoundPsk(bssid="11:22:33:44:55:66", essid="other", psk="not-ours")]

    result = _poll_until(tool, job, lambda r: r.value == "Submitted, waiting for a result")
    assert (result.status, result.actions) == (ToolStatus.RUNNING, JobAction.STOP)


def test_bad_key_ends_the_job(client, tmp_path):
    tool, capture = WpaSecTool(), _capture(tmp_path)
    job = _job(capture)
    client.submit_error = WpaSecError("wpa-sec rejected the API key")
    tool.launch(job, capture)

    result = _poll_until(tool, job, lambda r: r.status != ToolStatus.RUNNING)
    assert (result.status, result.value) == (ToolStatus.ERROR, "wpa-sec rejected the API key")


def test_unreachable_while_polling_keeps_the_job_running(client, tmp_path):
    tool, capture = WpaSecTool(), _capture(tmp_path)
    job = _job(capture)
    client.results_error = WpaSecUnreachable("Cannot reach wpa-sec")
    tool.launch(job, capture)

    result = _poll_until(tool, job, lambda r: r.value.startswith("Waiting ("))
    assert result.status == ToolStatus.RUNNING

    client.results_error = None
    client.found = [FoundPsk(bssid=_BSSID, essid="test", psk="secret-psk")]
    assert _poll_until(tool, job, lambda r: r.status != ToolStatus.RUNNING).keys == ("secret-psk",)


def test_already_submitted_capture_is_not_an_error(client, tmp_path):
    tool, capture = WpaSecTool(), _capture(tmp_path)
    job = _job(capture)
    client.submit_message = "This capture was already submitted"
    tool.launch(job, capture)
    client.found = [FoundPsk(bssid=_BSSID, essid="test", psk="secret-psk")]

    assert _poll_until(tool, job, lambda r: r.status != ToolStatus.RUNNING).keys == ("secret-psk",)


def test_stop_ends_the_job(client, tmp_path):
    tool, capture = WpaSecTool(), _capture(tmp_path)
    job = _job(capture)
    tool.launch(job, capture)
    _poll_until(tool, job, lambda r: r.value == "Submitted, waiting for a result")

    assert tool.apply(JobAction.STOP, job)
    result = _poll_until(tool, job, lambda r: r.status != ToolStatus.RUNNING)
    assert result.status == ToolStatus.STOPPED


def test_relaunched_app_polls_without_resubmitting(client, tmp_path):
    capture = _capture(tmp_path)
    job = _job(capture)
    job.tool_state = {"submitted": True, "endpoint": "https://wpa-sec.stanev.org", "bssid": _BSSID}
    tool = WpaSecTool()
    client.found = [FoundPsk(bssid=_BSSID, essid="test", psk="secret-psk")]

    result = _poll_until(tool, job, lambda r: r.status != ToolStatus.RUNNING)
    assert result.keys == ("secret-psk",)
    assert client.submitted == []


def test_job_on_another_endpoint_is_not_adopted(client, tmp_path):
    job = _job(_capture(tmp_path))
    job.tool_state = {"submitted": True, "endpoint": "https://old.example", "bssid": _BSSID}
    result = WpaSecTool().poll_status(job)
    assert result.status == ToolStatus.ERROR
    assert "URL changed" in result.value


def test_job_never_submitted_cannot_be_adopted(client, tmp_path):
    job = _job(_capture(tmp_path))
    job.tool_state = {}
    result = WpaSecTool().poll_status(job)
    assert result.status == ToolStatus.ERROR


def test_launch_refused_when_disabled(client, tmp_path, monkeypatch):
    monkeypatch.setattr(Config.wpa_sec, "enabled", False)
    capture = _capture(tmp_path)
    with pytest.raises(ValueError, match="WPA-Sec is off"):
        WpaSecTool().launch(_job(capture), capture)


def test_launch_refused_without_a_pcap(client, tmp_path):
    capture = _capture(tmp_path, suffix=".hc22000")
    with pytest.raises(ValueError, match="needs the .pcap"):
        WpaSecTool().launch(_job(capture), capture)


def test_auto_crack_config_needs_opt_in_and_key(client, monkeypatch):
    assert WpaSecTool().auto_crack_config() == {"confirmed": True}
    monkeypatch.setattr(Config.wpa_sec, "api_key", None)
    assert WpaSecTool().auto_crack_config() is None


# --- API client (urllib mocked) ---

def test_potfile_parsing_matches_bssid_colon_form():
    raw = (b"aabbccddeeff:112233445566:MyNet:password123\n"
           b"\n"
           b"001122334455:665544332211:Other:p4:ss:word\n"            # PSK with colons
           b"garbage line\n")
    found = api_module._parse_potfile(raw)
    assert found == [
        FoundPsk(bssid="aa:bb:cc:dd:ee:ff", essid="MyNet", psk="password123"),
        FoundPsk(bssid="00:11:22:33:44:55", essid="Other", psk="p4:ss:word"),
    ]


def test_submitted_before_detects_duplicates():
    assert submitted_before("This file was already submitted")
    assert not submitted_before("OK, queued for processing")


def _answer(monkeypatch, response):
    captured = {}

    class _Resp:
        def read(self):
            return response if isinstance(response, bytes) else b""
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    def urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["cookie"] = request.get_header("Cookie")
        captured["body"] = request.data
        captured["content_type"] = request.get_header("Content-type")
        if isinstance(response, Exception):
            raise response
        return _Resp()

    monkeypatch.setattr(api_module.urllib.request, "urlopen", urlopen)
    return captured


def test_submit_posts_multipart_with_key_cookie(monkeypatch, tmp_path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"PCAPDATA")
    captured = _answer(monkeypatch, b"OK")

    message = WpaSecClient("secret-key").submit(str(pcap))

    assert message == "OK"
    assert captured["url"] == "https://wpa-sec.stanev.org/?api&upload"
    assert captured["cookie"] == "key=secret-key"
    assert captured["content_type"].startswith("multipart/form-data; boundary=")
    assert b'filename="capture.pcap"' in captured["body"] and b"PCAPDATA" in captured["body"]


def test_results_fetches_potfile_with_key_cookie(monkeypatch):
    captured = _answer(monkeypatch, b"aabbccddeeff:112233445566:Net:pw\n")
    found = WpaSecClient("k").results()
    assert captured["url"] == "https://wpa-sec.stanev.org/?api&dl=1"
    assert found == [FoundPsk(bssid="aa:bb:cc:dd:ee:ff", essid="Net", psk="pw")]


def test_rejected_key_raises_wpa_sec_error(monkeypatch):
    _answer(monkeypatch, urllib.error.HTTPError("u", 403, "Forbidden", {}, None))
    with pytest.raises(WpaSecError, match="rejected the API key"):
        WpaSecClient("bad").results()


def test_network_failure_is_unreachable(monkeypatch):
    _answer(monkeypatch, urllib.error.URLError("refused"))
    with pytest.raises(WpaSecUnreachable):
        WpaSecClient("k").results()

"""WPA-Sec: submit a capture to wpa-sec.stanev.org's free distributed pool and poll for the key.

Opt-in only: a submit uploads the user's captured traffic to a third party, so the tool refuses to
launch unless ``Config.wpa_sec.enabled`` is set and an API key is stored. The task lives on the
server, so a relaunched wifit3 re-attaches and keeps polling without re-uploading."""
import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from wifit3.crack.hc22000_format import Hc22000Line
from wifit3.models import HASHLINE_CAPTURE_TYPES, PersistedCapture, ToolCapability, ToolResult, ToolStatus
from wifit3.models.jobs import JobAction, JobState, ToolName
from wifit3.persist.common import PCAP_SUFFIXES as _PCAP_SUFFIXES
from wifit3.persist.config import Config
from wifit3.vault.tools.base import VaultTool
from wifit3.vault.tools.wpa_sec_api import (FoundPsk, WpaSecClient, WpaSecError, WpaSecUnreachable,
                                            submitted_before)


logger = logging.getLogger(__name__)

POLL_SECONDS = 60.0


@dataclass
class _Run:
    client: WpaSecClient
    pcap_path: Optional[str]
    bssid: str
    submitted: bool
    result: ToolResult = field(default_factory=lambda: ToolResult(
        status=ToolStatus.RUNNING, value="Submitting to wpa-sec...", actions=JobAction.STOP))
    stop_requested: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread = field(init=False)


class WpaSecTool(VaultTool):
    name = ToolName.WPA_SEC
    label = "WPA-Sec"
    description = "Submit to wpa-sec.stanev.org's free cracking pool (WPA/WPA2/PMKID)"
    # ADOPTABLE: the capture is cracked on the server, so a relaunched wifit3 goes back to polling.
    capabilities = ToolCapability.ADOPTABLE
    capture_types = HASHLINE_CAPTURE_TYPES
    uploads_pcap = True

    def __init__(self) -> None:
        self._runs: Dict[str, _Run] = {}

    def can_crack(self, lines: Sequence[Hc22000Line]) -> bool:
        return bool(lines)

    def auto_crack_config(self) -> Optional[dict[str, Any]]:
        if not (Config.wpa_sec.enabled and Config.wpa_sec.api_key):
            return None
        return {"confirmed": True}

    def launch(self, job: JobState, capture: PersistedCapture) -> None:
        if not (Config.wpa_sec.enabled and Config.wpa_sec.api_key):
            raise ValueError("WPA-Sec is off: enable it and set an API key in Preferences")
        pcap_path = capture.path
        if Path(pcap_path).suffix.lower() not in _PCAP_SUFFIXES:
            raise ValueError("WPA-Sec needs the .pcap capture, which this AP has none of")
        job.tool_state["endpoint"] = Config.wpa_sec.url
        job.tool_state["bssid"] = capture.bssid
        run = self._new_run(job, pcap_path=pcap_path, submitted=False)
        self._start(job, run)

    def poll_status(self, job: JobState, assume_dead: bool = False) -> ToolResult:
        run = self._runs.get(job.job_id)
        if run is None:
            if not job.tool_state.get("submitted"):
                return ToolResult(status=ToolStatus.ERROR,
                                  value="wifit3 closed before the capture reached wpa-sec")
            if job.tool_state.get("endpoint") != Config.wpa_sec.url:
                return ToolResult(status=ToolStatus.ERROR,
                                  value=f"wpa-sec URL changed since this job started on "
                                        f"{job.tool_state.get('endpoint')}")
            run = self._new_run(job, pcap_path=None, submitted=True)
            run.result = ToolResult(status=ToolStatus.RUNNING, value="Reconnecting to wpa-sec...",
                                    actions=JobAction.STOP)
            self._start(job, run)
        job.tool_state["submitted"] = run.submitted
        result = run.result
        if result.status != ToolStatus.RUNNING:
            del self._runs[job.job_id]
        return result

    def apply(self, action: JobAction, job: JobState) -> bool:
        run = self._runs.get(job.job_id)
        if action is not JobAction.STOP or run is None or not run.thread.is_alive():
            return False
        run.stop_requested.set()
        return True

    def _new_run(self, job: JobState, pcap_path: Optional[str], submitted: bool) -> _Run:
        client = WpaSecClient(str(Config.wpa_sec.api_key), str(Config.wpa_sec.url))
        bssid = str(job.tool_state.get("bssid", "")).lower()
        return _Run(client=client, pcap_path=pcap_path, bssid=bssid, submitted=submitted)

    def _start(self, job: JobState, run: _Run) -> None:
        run.thread = threading.Thread(target=self._work, args=(run,), daemon=True,
                                      name=f"wpa_sec {job.job_id}")
        self._runs[job.job_id] = run
        run.thread.start()

    def _work(self, run: _Run) -> None:
        try:
            if not run.submitted:
                assert run.pcap_path is not None
                message = run.client.submit(run.pcap_path)
                run.submitted = True
                if submitted_before(message):
                    logger.info("wpa-sec already held this capture; polling for the result")
                else:
                    logger.info(f"Submitted capture to wpa-sec: {message or 'accepted'}")
            while True:
                if run.stop_requested.is_set():
                    run.result = ToolResult(status=ToolStatus.STOPPED, value="Stopped by user")
                    return
                try:
                    run.result = self._poll_result(run)
                except WpaSecUnreachable as e:
                    run.result = ToolResult(status=ToolStatus.RUNNING,
                                            value=f"Waiting ({e})", actions=JobAction.STOP)
                if run.result.status != ToolStatus.RUNNING:
                    return
                run.stop_requested.wait(POLL_SECONDS)
        except WpaSecError as e:
            run.result = ToolResult(status=ToolStatus.ERROR, value=str(e))
        except Exception as e:
            logger.exception("WPA-Sec job failed")
            run.result = ToolResult(status=ToolStatus.ERROR, value=str(e))

    def _poll_result(self, run: _Run) -> ToolResult:
        found = _match(run.client.results(), run.bssid)
        if found is None:
            return ToolResult(status=ToolStatus.RUNNING, value="Submitted, waiting for a result",
                              actions=JobAction.STOP)
        return ToolResult(status=ToolStatus.SUCCESS, value=f"Cracked! Key: {found.psk}",
                          percent=100.0, keys=(found.psk,))


def _match(found: list[FoundPsk], bssid: str) -> Optional[FoundPsk]:
    return next((f for f in found if f.bssid == bssid and f.psk), None)

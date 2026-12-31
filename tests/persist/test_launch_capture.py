"""ApState.launch_capture: pcap uploaders (WPA-Sec) get the raw .pcap, local crackers the .hc22000."""
from wifit3.models import CaptureType, PersistedCapture
from wifit3.persist.ap_state import ApState

BSSID = "b2:c3:1f:00:82:0c"
_HC = PersistedCapture(type=CaptureType.HS, timestamp=1, path="captures/android.hc22000", bssid=BSSID)
_PCAP = PersistedCapture(type=CaptureType.HS, timestamp=2,
                         path="captures/android_handshake.pcap", bssid=BSSID)


def _state(*, hashline, pcaps):
    return ApState(bssid=BSSID, ssids=(), ssid_bytes=None, hashlines=(), keys=(),
                   status=None, status_key=None, key_statuses={}, hashline_capture=hashline,
                   uncracked=(), exhausted_wordlists={}, handshake_and_pmkid_files=pcaps,
                   sae_commits=(), uncracked_sae_commits=())


def test_pcap_uploader_gets_the_raw_pcap_not_the_hashline():
    # handshake_and_pmkid_files also lists the derived .hc22000, and newest-first puts it first:
    # the pcap uploader must still skip it and pick the real .pcap.
    state = _state(hashline=_HC, pcaps=(_HC, _PCAP))
    assert state.launch_capture(uploads_pcap=True) is _PCAP


def test_local_cracker_gets_the_hc22000():
    state = _state(hashline=_HC, pcaps=(_PCAP,))
    assert state.launch_capture(uploads_pcap=False) is _HC


def test_pcap_uploader_without_a_pcap_gets_nothing():
    state = _state(hashline=_HC, pcaps=())
    assert state.launch_capture(uploads_pcap=True) is None

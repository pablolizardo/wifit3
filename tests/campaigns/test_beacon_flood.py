import random
from contextlib import asynccontextmanager

from wifit3.campaigns.beacon_flood import (BeaconFloodCampaign, fake_bss, fake_bsses, random_ssid)
from wifit3.dot11.ap import Encryption
from wifit3.dot11.mac import mac_to_str
from wifit3.models import AccessPoint


def test_random_ssid_fits_in_an_ssid_element():
    rng = random.Random(1)
    for _ in range(200):
        ssid = random_ssid(rng)
        assert 0 < len(ssid.encode("utf-8")) <= 32 and "-" in ssid


def test_fake_bss_is_open_with_a_local_bssid_on_the_channel():
    bss = fake_bss(6, random.Random(2))
    assert bss.encryption is Encryption.OPEN
    assert bss.channel == 6 and bss.ssid
    assert bss.bssid[0] == 0x02                       # locally administered


def test_fake_bsses_are_distinct_and_counted():
    bsses = fake_bsses(11, 64, random.Random(3))
    assert len(bsses) == 64
    assert len({b.bssid for b in bsses}) == 64
    assert all(b.channel == 11 for b in bsses)


def _ap(channel: int = 6) -> AccessPoint:
    return AccessPoint(bssid="aa:bb:cc:dd:ee:ff", ssid="Target", channel=channel)


class _FakeIface:
    def __init__(self, campaign_ref, stop_after: int):
        self.sent: list[bytes] = []
        self._ref = campaign_ref
        self._stop_after = stop_after

    async def send_no_wait(self, frame: bytes) -> bool:
        self.sent.append(bytes(frame))
        if len(self.sent) >= self._stop_after:
            self._ref[0].stopped = True
        return True


class _FakeArray:
    def __init__(self, iface):
        self._iface = iface

    @asynccontextmanager
    async def lease(self, channel=None, active_monitor=True):
        yield self._iface


async def test_loop_beacons_every_fake_ap_round_robin():
    ref: list = [None]
    iface = _FakeIface(ref, stop_after=3)
    camp = BeaconFloodCampaign(_FakeArray(iface), _ap(channel=6), count=3, rng=random.Random(7))
    ref[0] = camp

    await camp._loop()

    assert camp.beacons_sent >= 3
    assert all(frame[:2] == b"\x80\x00" for frame in iface.sent)   # all beacons
    want = {mac_to_str(b.bssid) for b in camp.bsses}
    sent_bssids = {mac_to_str(frame[16:22]) for frame in iface.sent}
    assert sent_bssids == want                                      # cycled through all three


async def test_loop_stops_when_requested_before_any_send():
    ref: list = [None]
    iface = _FakeIface(ref, stop_after=1000)
    camp = BeaconFloodCampaign(_FakeArray(iface), _ap(), count=5, rng=random.Random(1))
    ref[0] = camp
    camp.stopped = True

    await camp._loop()
    assert iface.sent == []

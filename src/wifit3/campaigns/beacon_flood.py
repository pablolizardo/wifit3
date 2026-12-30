"""Beacon flood: beacon many bogus open APs on the target's channel, so scanners and clients see a
crowd of fake networks. Noisy by nature (a stress / defensive test, not a targeted attack): it owns
the radio, leases the target's channel, and round-robins a fixed set of forged beacons.
"""
from __future__ import annotations

import asyncio
import logging
import random
import time
from typing import List, Optional

from wifit3.dot11.ap import BssConfig, Encryption, build_beacon
from wifit3.dot11.mac import mac_to_str, random_client_mac
from wifit3.models import AccessPoint
from wifit3.wlan.array import WlanArray

from . import treelog
from .campaign import Campaign

logger = logging.getLogger(__name__)

SSID_COUNT = 64
FRAME_GAP_SEC = 0.01
_SYLLABLES = ("free", "wifi", "net", "guest", "home", "fiber", "link", "spot", "zone", "air",
              "fast", "cafe", "hub", "signal", "cloud", "mesh")


def random_ssid(rng: random.Random) -> str:
    """A plausible 2.4/5 GHz-looking SSID, e.g. ``FreeNet-3F2A`` (always <= 32 octets)."""
    head = rng.choice(_SYLLABLES).capitalize() + rng.choice(_SYLLABLES).capitalize()
    return f"{head}-{rng.randrange(0x10000):04X}"


def fake_bss(channel: int, rng: random.Random) -> BssConfig:
    """One open fake AP: a random locally-administered BSSID and a random SSID on ``channel``."""
    return BssConfig(bssid=random_client_mac(), ssid=random_ssid(rng).encode("utf-8"),
                     channel=channel, encryption=Encryption.OPEN)


def fake_bsses(channel: int, count: int, rng: random.Random) -> List[BssConfig]:
    """``count`` fake APs with distinct BSSIDs (retried on the rare MAC/SSID collision)."""
    by_bssid: dict[bytes, BssConfig] = {}
    while len(by_bssid) < count:
        bss = fake_bss(channel, rng)
        by_bssid.setdefault(bss.bssid, bss)
    return list(by_bssid.values())


class BeaconFloodCampaign(Campaign):
    """Round-robin a set of forged open-AP beacons on the target's channel until stopped."""

    button_id = "btn-beacon-flood"
    key = "beacon_flood"
    idle_label = "Beacon Flood"
    run_label = "Stop Flood"
    idle_variant = "primary"
    run_variant = "error"

    @classmethod
    def visible(cls, ap: AccessPoint) -> bool:
        return True

    def status_under_card(self) -> str:
        return "● Beacon Flood"

    def status_headlines(self, vault) -> list[str]:
        return [f"[bold cyan]● Beacon Flood[/bold cyan] on CH {self.ap.channel}",
                f"[dim]{len(self.bsses)} fake SSIDs · {self.beacons_sent} beacons sent[/dim]"]

    def __init__(self, array: WlanArray, ap: AccessPoint, count: int = SSID_COUNT,
                 rng: Optional[random.Random] = None):
        super().__init__(array, ap)
        self.beacons_sent = 0
        self.bsses: List[BssConfig] = fake_bsses(ap.channel, count, rng or random.Random())
        self._tsf_zero = time.monotonic()

    def _tsf(self) -> int:
        return int((time.monotonic() - self._tsf_zero) * 1_000_000)

    async def _loop(self) -> None:
        self.log(treelog.branch(f"Flooding CH {self.ap.channel} with [bold]{len(self.bsses)}[/bold] "
                                "fake open APs"))
        async with self.array.lease(channel=self.ap.channel, active_monitor=False) as iface:
            while not self.stopped:
                for bss in self.bsses:
                    if self.stopped:
                        return
                    try:
                        await iface.send_no_wait(build_beacon(bss, self._tsf()))
                        self.beacons_sent += 1
                    except Exception:
                        logger.exception("beacon_flood send failed for %s", mac_to_str(bss.bssid))
                    await asyncio.sleep(FRAME_GAP_SEC)

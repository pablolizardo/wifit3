"""wpa-sec.stanev.org client: upload a capture, download the user's cracked results. The API key
travels as a ``key`` cookie; the upload is a multipart ``file`` field, the results a potfile of
``apmac:clientmac:essid:psk`` lines."""
import http.client
import re
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass

TIMEOUT_SECONDS = 30.0
_POTFILE_LINE = re.compile(r"([0-9a-fA-F]{12}):[0-9a-fA-F]{12}:(.*)")
_ALREADY = re.compile(r"already|duplicat", re.IGNORECASE)


class WpaSecError(Exception):
    """wpa-sec answered, but rejected the request (e.g. a bad API key)."""


class WpaSecUnreachable(WpaSecError):
    """No answer from wpa-sec, or an answer that isn't its API."""


@dataclass(frozen=True)
class FoundPsk:
    bssid: str          # colon form, lower case
    essid: str
    psk: str


class WpaSecClient:
    def __init__(self, api_key: str, url: str = "https://wpa-sec.stanev.org") -> None:
        self.api_key = api_key.strip()
        self.base = url.strip().rstrip("/")

    def submit(self, pcap_path: str) -> str:
        """Upload one capture; the server's own message. A capture it already holds is not an
        error: the message then says so, and ``submitted_before`` reads True of it."""
        with open(pcap_path, "rb") as handle:
            payload = handle.read()
        body, content_type = _multipart("file", pcap_path.rsplit("/", 1)[-1], payload)
        raw = self._read(f"{self.base}/?api&upload", data=body,
                         headers={"Content-Type": content_type}, method="POST")
        return raw.decode("utf-8", errors="replace").strip()

    def results(self) -> list[FoundPsk]:
        """Every net wpa-sec has cracked for this key."""
        raw = self._read(f"{self.base}/?api&dl=1", data=None, headers={}, method="GET")
        return _parse_potfile(raw)

    def check_key(self) -> None:
        """Raise ``WpaSecError`` unless the key is accepted; a cracked-nets download that parses
        proves it (an empty potfile is a valid answer)."""
        self.results()

    def _read(self, url: str, *, data: bytes | None, headers: dict[str, str], method: str) -> bytes:
        request = urllib.request.Request(
            url, data=data, headers={**headers, "Cookie": f"key={self.api_key}"}, method=method)
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return response.read()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise WpaSecError("wpa-sec rejected the API key") from None
            raise WpaSecUnreachable(f"HTTP {e.code} from {self.base}") from None
        except urllib.error.URLError as e:
            raise WpaSecUnreachable(f"Cannot reach {self.base}: {e.reason}") from None
        except (OSError, http.client.HTTPException) as e:
            raise WpaSecUnreachable(f"Cannot reach {self.base}: {e}") from None


def submitted_before(message: str) -> bool:
    return bool(_ALREADY.search(message))


def _parse_potfile(raw: bytes) -> list[FoundPsk]:
    found: list[FoundPsk] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        match = _POTFILE_LINE.fullmatch(line.strip())
        if match is None or ":" not in match.group(2):
            continue
        mac = match.group(1).lower()
        essid, psk = match.group(2).split(":", 1)
        bssid = ":".join(mac[i:i + 2] for i in range(0, 12, 2))
        found.append(FoundPsk(bssid=bssid, essid=essid, psk=psk))
    return found


def _multipart(field: str, filename: str, payload: bytes) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    head = (f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; '
            f'filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n')
    body = head.encode("utf-8") + payload + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return body, f"multipart/form-data; boundary={boundary}"

"""Build candidate WPA passphrases from operator-supplied keyword hints.

Given a handful of words that describe a network (its SSID, the venue, the
owner's interests), expand them with the case, leet, affix and pairing habits
people fall back on when they invent a passphrase, bounded to WPA length.
"""

import datetime
import re
from pathlib import Path
from typing import Iterable, Iterator, List

WPA_MIN_LEN = 8
WPA_MAX_LEN = 63
DEFAULT_MAX_CANDIDATES = 200_000

_LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7", "b": "8", "g": "9"}
_VOWEL_LEET = {"a": "4", "e": "3", "i": "1", "o": "0"}
_DIGIT_SUFFIXES = ("", "1", "2", "12", "123", "1234", "12345", "123456", "1234567",
                   "12345678", "0", "00", "01", "007", "69", "321", "111", "123123",
                   "11", "22", "99", "2020")
_SYMBOL_SUFFIXES = ("", "!", "!!", "@", "#", "$", ".", "*", "?", "_")
_PREFIXES = ("", "1", "123", "!", "@", "#")
_SEPARATORS = ("", "-", "_", ".", "@")
_PAIR_SUFFIXES = ("", "1", "123", "!", "2024", "2025", "2026")
_WORD = re.compile(r"[^0-9A-Za-z]+")


def _normalize(keywords: Iterable[str]) -> List[str]:
    seen: dict[str, None] = {}
    for raw in keywords:
        for token in _WORD.split(raw.strip()):
            if token:
                seen.setdefault(token.lower(), None)
    return list(seen)


def _cases(word: str) -> List[str]:
    return list(dict.fromkeys([word, word.capitalize(), word.upper()]))


def _leet(word: str) -> List[str]:
    full = "".join(_LEET.get(c, c) for c in word)
    vowels = "".join(_VOWEL_LEET.get(c, c) for c in word)
    return [v for v in dict.fromkeys([full, vowels]) if v != word]


def keyword_forms(word: str) -> List[str]:
    """The cased and leetspeak spellings of one lowercase keyword."""
    forms = _cases(word)
    for leeted in _leet(word):
        forms.extend(_cases(leeted))
    return list(dict.fromkeys(forms))


def recent_years(span: int = 36) -> List[str]:
    this_year = datetime.date.today().year
    full = [str(y) for y in range(this_year + 1, this_year - span, -1)]
    short = [y[2:] for y in full]
    return list(dict.fromkeys(full + short))


def _affixed(form: str) -> Iterator[str]:
    yield form
    for suffix in _DIGIT_SUFFIXES + _SYMBOL_SUFFIXES:
        if suffix:
            yield form + suffix
    for prefix in _PREFIXES:
        if prefix:
            yield prefix + form


def generate(keywords: Iterable[str], *, min_len: int = WPA_MIN_LEN,
             max_len: int = WPA_MAX_LEN, combine: bool = True,
             include_years: bool = True,
             max_candidates: int = DEFAULT_MAX_CANDIDATES) -> Iterator[str]:
    """Yield unique WPA-length passphrase candidates built from the keywords."""
    bases = _normalize(keywords)
    years = recent_years() if include_years else []
    seen: set[str] = set()
    emitted = 0

    def offer(candidate: str) -> Iterator[str]:
        nonlocal emitted
        if min_len <= len(candidate) <= max_len and candidate not in seen:
            seen.add(candidate)
            emitted += 1
            yield candidate

    for base in bases:
        for form in keyword_forms(base):
            for candidate in _affixed(form):
                yield from offer(candidate)
                if emitted >= max_candidates:
                    return
            for year in years:
                yield from offer(form + year)
                if emitted >= max_candidates:
                    return

    if combine:
        for left, right in ((a, b) for a in bases for b in bases if a != b):
            for lf in _cases(left):
                for rf in _cases(right):
                    for sep in _SEPARATORS:
                        joined = lf + sep + rf
                        for suffix in _PAIR_SUFFIXES:
                            yield from offer(joined + suffix)
                            if emitted >= max_candidates:
                                return


def write_wordlist(path: Path, keywords: Iterable[str], **options) -> int:
    """Write the generated candidates to ``path`` (one per line); return the count."""
    count = 0
    with open(path, "w", encoding="utf-8") as sink:
        for candidate in generate(keywords, **options):
            sink.write(candidate + "\n")
            count += 1
    return count

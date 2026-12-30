import datetime

from wifit3.crack import wordlist_gen as wg


def test_keyword_forms_cover_case_and_leet():
    forms = set(wg.keyword_forms("gym"))
    assert {"gym", "Gym", "GYM"} <= forms
    assert "9ym" in forms          # full leet: g -> 9
    assert "Gym".capitalize() == "Gym"


def test_keywords_are_split_deduped_and_lowercased():
    out = list(wg.generate(["Gimnasio gym", "GYM", "gimnasio"], combine=False, include_years=False))
    assert "gimnasio1" in out
    assert "gym12345" in out             # short keyword only reaches WPA length once extended
    assert len(out) == len(set(out))     # no duplicates despite repeated/mixed-case inputs


def test_only_wpa_length_candidates_are_emitted():
    out = list(wg.generate(["gym"], max_candidates=5000))
    assert all(wg.WPA_MIN_LEN <= len(p) <= wg.WPA_MAX_LEN for p in out)
    assert "gym" not in out              # too short on its own
    assert "gymgymgym" in out or "gym12345" in out


def test_energym_scenario_produces_human_guesses():
    out = set(wg.generate(["ENERGYM", "gimnasio", "pesas", "gym", "musculos", "ejercicios"]))
    assert "Gimnasio123" in out
    assert "pesas2025" in out
    assert "ejercicios1" in out
    assert any(p.startswith("gimnasio") and p.endswith("gym") for p in out)   # keyword pairing


def test_years_follow_the_calendar():
    this_year = str(datetime.date.today().year)
    out = set(wg.generate(["musculos"], combine=False))
    assert "musculos" + this_year in out


def test_max_candidates_caps_output():
    out = list(wg.generate(["gimnasio", "pesas", "gym"], max_candidates=50))
    assert len(out) == 50


def test_write_wordlist_counts_and_writes(tmp_path):
    path = tmp_path / "energym.txt"
    count = wg.write_wordlist(path, ["ENERGYM", "gym"], max_candidates=100)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert count == len(lines) == 100
    assert all(lines)

"""Compare view: free-tier limits side by side for similar APIs."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _exec_catalog_section():
    """Exec the pure catalog section of keyvault_app.py (SYNONYMS, relevance, filter_catalog,
    clean_price, comparison_rows, compare_rows, slug) without running the Streamlit app top-level,
    which would pollute Streamlit's global state and break AppTest elsewhere in the suite."""
    src = (ROOT / "keyvault_app.py").read_text(encoding="utf-8")
    ns = {}
    exec("from __future__ import annotations\nimport re\n"
         + src[src.index("# what people type"):src.index("# ---------- session")], ns)
    return ns


@pytest.fixture
def ns():
    return _exec_catalog_section()


def test_compare_rows_shows_free_limits(ns):
    compare_rows = ns["compare_rows"]
    items = [
        {"name": "OpenWeatherMap", "pricing": "free", "free_limit": "1,000,000 calls/month",
         "starting_price": None, "best_for": "", "description": "Global weather data", "key_url": "k1"},
        {"name": "WeatherAPI", "pricing": "free-tier", "free_limit": None,
         "starting_price": "$9/month", "best_for": "", "description": "Weather forecast", "key_url": "k2"},
        {"name": "PaidOnly", "pricing": "paid", "free_limit": None, "starting_price": None,
         "best_for": "", "description": "x", "key_url": "k3"},
    ]
    rows = compare_rows(items)
    assert [r["Service"] for r in rows] == ["OpenWeatherMap", "WeatherAPI", "PaidOnly"]
    assert rows[0]["Free includes"] == "1,000,000 calls/month"
    assert rows[0]["Paid from"] == "-"
    assert rows[1]["Paid from"] == "$9/month"
    assert rows[2]["Pricing"] == "paid"


def test_compare_rows_free_limit_defaults_to_dash(ns):
    compare_rows = ns["compare_rows"]
    rows = compare_rows([{"name": "X", "pricing": "free", "free_limit": None,
                          "starting_price": None, "best_for": "", "description": "d", "key_url": "k"}])
    assert rows[0]["Free includes"] == "-"


def test_filter_catalog_excludes_paid_for_compare(ns):
    filter_catalog = ns["filter_catalog"]
    cat = [
        {"name": "A", "description": "weather api", "pricing": "free", "category": "weather", "free_limit": "free tier"},
        {"name": "B", "description": "weather api", "pricing": "paid", "category": "weather", "free_limit": None},
    ]
    results = filter_catalog(cat, "", "weather", "free")
    assert [r["name"] for r in results] == ["A"]


def test_compare_tab_renders_with_table():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "keyvault_app.py"), default_timeout=60).run()
    assert not at.exception
    tabs = {t.label: t for t in at.tabs}
    assert "Compare" in tabs
    ct = tabs["Compare"]
    dataframes = [b.value for b in ct.children.values() if type(b).__name__ == "Dataframe"]
    assert dataframes, "expected a compare dataframe"
    df = dataframes[0]
    assert list(df.columns) == ["Service", "Pricing", "Free includes", "Paid from", "Best for", "Key link"]
    assert len(df) > 0
    assert set(df["Pricing"]).issubset({"free", "free-tier"})
    assert "OpenWeatherMap" in set(df["Service"])
    # at least one service shows a free limit (proves free limits render side by side)
    assert (df["Free includes"] != "-").any()


def test_compare_tab_filters_by_category():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "keyvault_app.py"), default_timeout=60).run()
    assert not at.exception
    sb = at.selectbox(key="compare_category")
    assert sb is not None
    sb.set_value("weather").run()
    assert not at.exception
    tabs = {t.label: t for t in at.tabs}
    ct = tabs["Compare"]
    dataframes = [b.value for b in ct.children.values() if type(b).__name__ == "Dataframe"]
    assert dataframes
    df = dataframes[0]
    assert len(df) > 0
    services = set(df["Service"])
    assert "OpenWeatherMap" in services or "WeatherAPI" in services
    assert "QWeather" not in services  # paid weather service excluded

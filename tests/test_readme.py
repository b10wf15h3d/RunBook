"""The README's links, pictures, tool tables and setup options match the app."""
import re

from app.config import BASE_DIR
from app.registry import all_modules, load_modules

README = (BASE_DIR / "README.md").read_text(encoding="utf-8")


def _anchors() -> set[str]:
    """Heading anchors as GitHub makes them."""
    text = re.sub(r"```.*?```", "", README, flags=re.S)
    names = re.findall(r"^#{1,6} (.+)$", text, re.M)
    return {re.sub(r"[^\w\- ]", "", n.lower()).replace(" ", "-") for n in names}


def _table_rows() -> dict[str, list[str]]:
    part = README.split("## Tools and the services they cover")[1].split("\n---\n")[0]
    rows = {}
    for line in part.splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        for cell in cells[:2]:
            rows.setdefault(cell, []).append(line)
    return rows


def test_links_and_pictures_work():
    anchors = _anchors()
    missing = [a for a in re.findall(r"\]\(#([^)]+)\)", README) if a not in anchors]
    assert not missing, missing
    pictures = re.findall(r"!\[[^\]]+\]\(([^)]+)\)", README)
    assert pictures and all((BASE_DIR / p).is_file() for p in pictures)
    assert {p.rsplit("/", 1)[1] for p in pictures} == {f.name for f in (BASE_DIR / "docs/screenshots").iterdir()}


def test_every_tool_is_listed_with_its_services():
    load_modules()
    rows = _table_rows()
    modules = [m for m in all_modules() if type(m).__module__.startswith("modules.")]   # not test helpers
    assert len(modules) > 40
    assert f"RunBook has {len(modules)} tools" in README
    for m in modules:
        assert m.name in rows, f"{m.name} isn't in the README's tool tables"
        if m.target_type == "service" and m.service_names:
            assert any(all(f"`{s}`" in line for s in m.service_names) for line in rows[m.name]), m.name


def test_every_setup_option_is_listed():
    script = (BASE_DIR / "setup.sh").read_text(encoding="utf-8")
    options = set(re.findall(r"--[a-z-]+(?=\))", script.split("for arg in")[1].split("done")[0]))
    table = README.split("### Setup options")[1].split("\n## ")[0]
    assert options and all(f"`{o}`" in table for o in options), options


def test_every_setting_is_listed():
    config = (BASE_DIR / "config.example.toml").read_text(encoding="utf-8")
    table = README.split("### Settings (config.toml)")[1].split("\n### ")[0]
    for name in re.findall(r"^(\w+) = ", config, re.M):
        assert f"`{name}`" in table, name

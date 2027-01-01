"""The dashboard page is split into files; both the local server and the static build must ship them all."""

import re

import pytest

from triageguard import dashboard

LOCAL_REF = re.compile(r'(?:src|href)="((?:js/|css/)?[\w-]+\.(?:js|css))"')
IMPORT_REF = re.compile(r'from "\./([\w-]+\.js)"|import "\./([\w-]+\.js)"')


def test_every_referenced_asset_is_served():
    assets = dashboard.page_assets()
    refs = LOCAL_REF.findall(dashboard.PAGE.read_text(encoding="utf-8"))
    styles = {f"css/{p.name}" for p in (dashboard.PAGE_DIR / "css").glob("*.css")}
    assert set(refs) == styles | {"js/main.js"}
    assert all(f"/{ref}" in assets for ref in refs)
    for url, path in assets.items():
        if url.endswith(".js"):
            for names in IMPORT_REF.findall(path.read_text(encoding="utf-8")):
                assert f"/js/{names[0] or names[1]}" in assets


def test_every_script_is_reachable_from_main():
    """A module nobody imports never runs, so its buttons would silently do nothing."""
    js = dashboard.PAGE_DIR / "js"
    seen, queue = set(), ["main.js"]
    while queue:
        name = queue.pop()
        if name not in seen:
            seen.add(name)
            text = (js / name).read_text(encoding="utf-8")
            queue += [a or b for a, b in IMPORT_REF.findall(text)]
    assert seen == {p.name for p in js.glob("*.js")}


def test_static_build_copies_assets_and_sets_flag(tmp_path):
    site = dashboard.build_site(tmp_path / "no-results", tmp_path / "site")
    page = (site / "index.html").read_text(encoding="utf-8")
    assert 'data-static="true"' in page
    assert 'data-static="false"' not in page
    for url, src in dashboard.page_assets().items():
        assert (site / url.lstrip("/")).read_bytes() == src.read_bytes()


@pytest.mark.parametrize("path", ["/../pyproject.toml", "/js/../../pyproject.toml", "/index.html.bak"])
def test_only_known_assets_are_reachable(path):
    assert path not in dashboard.page_assets()


def test_evidence_is_named_without_its_folders():
    assert dashboard.evidence_name(r"D:\Work\case 1\memory.dmp") == "memory.dmp"
    assert dashboard.evidence_name("/home/me/case/memory.vmem") == "memory.vmem"
    assert dashboard.evidence_name("crypto/") == "crypto"
    assert dashboard.evidence_name("") == ""


def test_published_results_name_no_folders():
    for dump in dashboard.load("results")["dumps"]:
        assert not [f["source"] for f in dump["findings"] if "/" in f["source"] or "\\" in f["source"]]

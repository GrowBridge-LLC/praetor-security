"""The Rust workspace states the same licence as the Python package."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_the_rust_workspace_states_the_licence_of_the_python_package():
    cargo = (ROOT / "rust" / "Cargo.toml").read_text(encoding="utf-8")
    package = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "Affero General Public License v3 or later" in package
    assert re.findall(r'^license = "(.*)"$', cargo, re.M) == ["AGPL-3.0-or-later"]


def test_each_crate_inherits_the_workspace_licence():
    crates = sorted((ROOT / "rust").glob("*/Cargo.toml"))
    assert crates
    for crate in crates:
        assert re.search(r"^license\.workspace = true$",
                         crate.read_text(encoding="utf-8"), re.M), crate

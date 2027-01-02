"""LIMITS.md names the placeholder forms in short plain sentences."""
import pathlib

_LIMITS = pathlib.Path(__file__).resolve().parent.parent / "references" / "LIMITS.md"


def test_limits_placeholders_name_the_main_forms():
    text = _LIMITS.read_text(encoding="utf-8")
    start = text.index("- **Placeholders.**")
    end = text.index("### sast", start)
    block = text[start:end]
    assert "The main forms are" in block
    assert "The forms are" not in block
    assert "$NAME" in block and "capitals or as placeholder words" in block
    for form in ("%s", "%d", "$1", "{0}", '${env["X"]}'):
        assert form in block, form
    assert "several references after each other" in block
    assert "`$(...)` and `{{...}}` can hold `-` in the first name" in block
    assert "A part after a dot can be one to three digits" in block
    assert "`{{0}}`" in block
    assert "high-entropy-string" in block
    assert "LOW" in block

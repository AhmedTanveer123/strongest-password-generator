import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_generator import (
    AMBIGUOUS, WORDS, crack_time_estimate, entropy_bits,
    generate_passphrase, generate_password, strength_label,
)


def test_length_and_classes():
    for _ in range(50):
        pw = generate_password(20)
        assert len(pw) == 20
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in "!@#$%^&*()-_=+[]{};:,.<>?/" for c in pw)


def test_no_symbols():
    pw = generate_password(16, symbols=False)
    assert pw.isalnum()


def test_exclude_ambiguous():
    for _ in range(50):
        pw = generate_password(24, exclude_ambiguous=True)
        assert not (set(pw) & AMBIGUOUS)


def test_uniqueness():
    assert len({generate_password(20) for _ in range(100)}) == 100


def test_passphrase():
    phrase = generate_passphrase(6)
    parts = phrase.split("-")
    assert len(parts) == 6
    assert all(w in WORDS for w in parts)


def test_entropy_and_labels():
    assert entropy_bits(10, 2) == 10
    assert strength_label(30) == "WEAK"
    assert strength_label(120) == "EXTREME"
    assert "years" in crack_time_estimate(100)

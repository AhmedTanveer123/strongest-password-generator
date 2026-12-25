#!/usr/bin/env python3
"""Strongest Password Generator — cryptographically secure, offline, zero deps.

Uses Python's `secrets` module (OS CSPRNG), never `random`. Every password
is guaranteed to contain each selected character class, and the tool reports
the real entropy in bits plus a rough offline crack-time estimate so you can
see exactly how strong the result is.

Examples:
    python password_generator.py                  # 20 chars, all classes
    python password_generator.py -l 32 -n 5       # five 32-char passwords
    python password_generator.py --passphrase 10  # 10-word passphrase (~63 bits)
    python password_generator.py --no-symbols --exclude-ambiguous
"""

from __future__ import annotations

import argparse
import math
import secrets
import string
import sys

AMBIGUOUS = set("Il1O0|`'\"")
# Small built-in word list for passphrases (common, easy to type).
WORDS = (
    "apple river tiger mountain silver ocean forest thunder golden window "
    "falcon desert crystal harbor velvet rocket meadow copper island breeze "
    "candle marble pepper saddle willow anchor basket comet dagger ember "
    "flint garden hammer ivory jungle kettle lemon magnet nectar orchard "
    "pencil quartz ribbon saffron timber umbrella valley walnut yellow zephyr "
    "atlas beacon cedar delta eagle fjord granite heron indigo jasper "
    "koala lagoon meteor nomad onyx prairie quiver raven summit tundra "
    "unity vortex whisper xenon yonder zenith almond birch cobalt dune"
).split()


def build_alphabet(symbols: bool = True, exclude_ambiguous: bool = False) -> list[str]:
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        classes.append("!@#$%^&*()-_=+[]{};:,.<>?/")
    if exclude_ambiguous:
        classes = ["".join(c for c in cls if c not in AMBIGUOUS) for cls in classes]
    return [cls for cls in classes if cls]


def generate_password(length: int = 20, symbols: bool = True,
                      exclude_ambiguous: bool = False) -> str:
    """Generate one password containing at least one char of each class."""
    classes = build_alphabet(symbols, exclude_ambiguous)
    if length < len(classes):
        raise ValueError(f"length must be at least {len(classes)}")
    chars = [secrets.choice(cls) for cls in classes]          # guarantee classes
    pool = "".join(classes)
    chars += [secrets.choice(pool) for _ in range(length - len(classes))]
    # Fisher-Yates shuffle with CSPRNG so guaranteed chars aren't predictable.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def generate_passphrase(words: int = 6, separator: str = "-") -> str:
    if words < 3:
        raise ValueError("passphrase needs at least 3 words")
    return separator.join(secrets.choice(WORDS) for _ in range(words))


def entropy_bits(length: int, pool_size: int) -> float:
    return length * math.log2(pool_size)


def crack_time_estimate(bits: float, guesses_per_second: float = 1e11) -> str:
    """Rough offline crack time vs a fast GPU rig (100B guesses/sec)."""
    seconds = (2 ** (bits - 1)) / guesses_per_second  # average: half the space
    for unit, size in [("years", 365.25 * 24 * 3600), ("days", 86400),
                       ("hours", 3600), ("minutes", 60)]:
        if seconds >= size:
            value = seconds / size
            if value >= 1e6:
                return f"{value:.2e} {unit}"
            return f"{value:,.0f} {unit}"
    return f"{seconds:,.0f} seconds"


def strength_label(bits: float) -> str:
    if bits < 40:
        return "WEAK"
    if bits < 60:
        return "FAIR"
    if bits < 80:
        return "STRONG"
    if bits < 100:
        return "VERY STRONG"
    return "EXTREME"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Cryptographically secure password generator")
    p.add_argument("-l", "--length", type=int, default=20, help="password length (default 20)")
    p.add_argument("-n", "--count", type=int, default=1, help="how many to generate")
    p.add_argument("--no-symbols", action="store_true", help="letters and digits only")
    p.add_argument("--exclude-ambiguous", action="store_true",
                   help="drop look-alike chars (Il1O0 etc.)")
    p.add_argument("--passphrase", type=int, metavar="WORDS",
                   help="generate a passphrase of WORDS words instead")
    args = p.parse_args(argv)

    if args.passphrase:
        bits = args.passphrase * math.log2(len(WORDS))
        for _ in range(args.count):
            print(generate_passphrase(args.passphrase))
    else:
        pool = sum(len(c) for c in build_alphabet(not args.no_symbols,
                                                  args.exclude_ambiguous))
        bits = entropy_bits(args.length, pool)
        for _ in range(args.count):
            print(generate_password(args.length, not args.no_symbols,
                                    args.exclude_ambiguous))
    print(f"\nEntropy: {bits:.1f} bits ({strength_label(bits)}) | "
          f"offline crack estimate: {crack_time_estimate(bits)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

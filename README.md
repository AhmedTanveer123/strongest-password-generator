# Strongest Password Generator

A cryptographically secure password and passphrase generator.
One Python file, zero dependencies, fully offline.

Most "random password" scripts use Python's `random` module, which is
**not** safe for passwords — its output is predictable. This tool uses the
`secrets` module (the operating system's CSPRNG) for every character and
every shuffle step.

## Features

- Guaranteed character classes: every password contains lowercase,
  uppercase, digits, and symbols (unless you turn symbols off)
- Real entropy reported in bits, with a strength label
- Rough offline crack-time estimate (vs. a 100B guesses/sec GPU rig)
- Passphrase mode (easy to type, still strong)
- `--exclude-ambiguous` drops look-alike characters (`Il1O0`)
- Batch generation with `-n`

## Usage

```bash
python password_generator.py                  # 20 chars, all classes
python password_generator.py -l 32 -n 5       # five 32-char passwords
python password_generator.py --passphrase 10  # 10-word passphrase (~63 bits)
python password_generator.py --no-symbols --exclude-ambiguous
```

Example:

```
$ python password_generator.py -l 24
xK9#mQ2$vL8!pR4&nW7@zT3%
Entropy: 155.0 bits (EXTREME) | offline crack estimate: 7.37e+27 years
```

## How strong is strong?

| Bits | Label | Meaning |
|------|-------|---------|
| < 40 | WEAK | crackable |
| 60+ | STRONG | fine for most accounts |
| 80+ | VERY STRONG | serious accounts |
| 100+ | EXTREME | effectively uncrackable offline |

Length beats complexity: a 24-character password from a 94-char pool has
~155 bits of entropy. No known offline attack touches that.

## Tests

```bash
python -m pytest tests/
```

## License

MIT

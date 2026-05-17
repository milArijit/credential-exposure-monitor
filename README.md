# Smart Password & Credential Exposure Monitor

A security auditing CLI that checks whether your passwords have appeared in known data breaches, analyses their strength, and detects risky reuse across your accounts — all from your terminal, with your passwords never leaving your machine in plaintext.

```
┌─────────────────────────── github ───────────────────────────┐
│  Account             github                                  │
│  Length              16                                      │
│  Character classes   4/4                                     │
│  Entropy             104.9 bits (Strong)                     │
│  Breach status       not found in known breaches             │
│  Security score      95/100  A                               │
└──────────────────────────────────────────────────────────────┘
```

## Features

- **Breach detection** — checks passwords against the [HaveIBeenPwned](https://haveibeenpwned.com/) Passwords database using **k-anonymity**, so your password never leaves your machine in plaintext or as a full hash.
- **Strength analysis** — entropy in bits, character-class composition, common-password detection.
- **Reuse detection** — finds exact duplicates and near-duplicates (e.g. `MyP@ss2024` vs `MyP@ss2025`) using string similarity.
- **Composite security scoring** — a 0–100 score and A–F grade per password, with reasons.
- **Bulk audit** — feed in a CSV export from your password manager for a full ranked report.

## How privacy is preserved

When you check a password, the tool:

1. Hashes the password locally with SHA-1.
2. Sends only the **first 5 hex characters** of the hash to the HIBP API.
3. Receives back every breached hash starting with those 5 characters (~500 suffixes).
4. Checks locally whether the remaining 35 characters of your hash are in that list.

This is the k-anonymity model used by HIBP. The API cannot determine which password you are checking — only that you checked something starting with those 5 hex characters.

## Installation

Requires Python 3.10 or later.

```bash
git clone https://github.com/<your-username>/credential-exposure-monitor.git
cd credential-exposure-monitor
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

### Check a single password

The password is prompted for and never echoed to the terminal:

```bash
python credmon.py check
python credmon.py check --label github
```

### Audit a CSV export

Most password managers (Bitwarden, 1Password, Chrome, Firefox, LastPass) can export your saved passwords to CSV. Point the tool at the file:

```bash
python credmon.py audit path/to/export.csv
```

Optional flags:

| Flag | Purpose |
|------|---------|
| `--skip-breach-check` | Run offline (strength and reuse only, no HIBP calls) |
| `--similarity-threshold 0.8` | Adjust the near-duplicate threshold (default 0.75) |

The audit ranks accounts worst-first and ends with a summary panel:

```
Average security score: 62/100
Accounts with breached passwords: 3
Accounts with reused passwords: 2
```

### Try it with the sample data

```bash
python credmon.py audit samples/example_export.csv
```

The sample contains intentionally weak and reused passwords so you can see the tool in action without exporting your real vault.

## CSV format

The loader looks for any of these column names (case-insensitive):

- **Label**: `name`, `title`, `site`, `label`
- **URL**: `url`, `website`, `uri`, `domain`
- **Username**: `username`, `user`, `login`, `email`
- **Password**: `password`, `pwd`, `pass`

This covers the default export format of every major password manager.

## Project structure

```
credential-exposure-monitor/
├── credmon.py                 # CLI entry point
├── monitor/
│   ├── __init__.py
│   ├── breach_checker.py      # HIBP k-anonymity lookup
│   ├── strength_analyzer.py   # Entropy + composition analysis
│   ├── reuse_detector.py      # Duplicate + similarity detection
│   ├── scorer.py              # Composite 0–100 scoring
│   └── csv_loader.py          # Password-manager export ingestion
├── samples/
│   └── example_export.csv     # Demo data
├── tests/
│   └── test_monitor.py        # Unit tests (no network)
├── requirements.txt
├── LICENSE
└── README.md
```

## Running the tests

```bash
pytest -v
```

The tests cover strength scoring, duplicate/similarity detection, scoring penalties, and CSV ingestion. They do not hit the network.

## Scoring model

Each password starts at 100 points; the scorer deducts based on findings:

| Finding | Penalty |
|---|---|
| Very weak entropy (< 28 bits) | −50 |
| Weak entropy (< 36 bits) | −35 |
| Reasonable entropy (< 60 bits) | −15 |
| Strong entropy (< 128 bits) | −5 |
| On the common-password list | −25 |
| Found in HIBP breaches | −40 |
| Reused on another account | −20 |
| Near-duplicate of another password | −5 each (capped at −15) |

| Score | Grade |
|---|---|
| 85–100 | A |
| 70–84 | B |
| 55–69 | C |
| 40–54 | D |
| 0–39 | F |

These thresholds are tuneable in `monitor/scorer.py`.

## Limitations and honest caveats

- Entropy is calculated assuming a uniformly random password drawn from the implied character set. Human-chosen passwords are not uniformly random, so this **overestimates strength**. The breach check and common-password list partially compensate, but the score should be treated as a guide, not a guarantee.
- The common-password list is small. A library like [zxcvbn](https://github.com/dropbox/zxcvbn) would be more accurate but adds a heavy dependency.
- Near-duplicate detection uses `difflib.SequenceMatcher`, which catches the obvious cases (incrementing digits, swapping characters) but not transformations like full word substitution.
- Email breach checking is not included. The HIBP breached-account API requires a paid key; the Passwords API used here is free.

## Roadmap

- [ ] Optional email breach lookup with a user-provided HIBP API key
- [ ] zxcvbn-style pattern detection
- [ ] HTML report export
- [ ] Browser autofill database parsing (Chrome / Firefox local files)
- [ ] Watch mode that periodically re-checks a vault

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

- [Troy Hunt](https://www.troyhunt.com/) and the [HaveIBeenPwned](https://haveibeenpwned.com/) project for the breach corpus and the k-anonymity API design.

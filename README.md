# Hash Identifier

A small command-line tool that looks at a hash string and tells you which algorithm probably produced it. It reads the prefix, the length and the character set, then prints a ranked list of candidates with a confidence level and the reason for each guess.

> **This project can be taken much further.** The rule tables are easy to extend, and the output is meant to feed into a cracking workflow. See [Taking it further](#taking-it-further) for ideas.

This is my own hand-typed recreation of the [hash-identifier project](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/foundations/hash-identifier) from CarterPerez-dev's Cybersecurity-Projects collection. I typed it out line by line, debugged it, shortened the comments and added tests.

## Features

- Identifies hashes by **prefix**: Argon2, bcrypt, SHA-512/256 crypt, MD5 crypt, Apache `apr1`, yescrypt, phpass (WordPress, phpBB), Drupal 7, scrypt, Django and LDAP formats
- Recognises **special formats**: NetNTLMv1/v2 challenge-response records, MySQL5 (`*` + 40 uppercase hex) and traditional 13-character DES crypt
- Falls back to **hex length** matching for raw digests from 16 to 128 hex characters (MD5, SHA-1, SHA-256, SHA-512 and others)
- Flags a generic `$algo$...` PHC string when there is no specific rule for it
- Warns you when the input is a **JWT or a base64 blob**, which are not hashes
- Colour-coded table output through [rich](https://github.com/Textualize/rich)
- Exit code `0` when something matched, `1` when nothing did

## How confidence works

| Confidence | Meaning |
|------------|---------|
| `high` | Known prefix or an unmistakable format. The hash announces what it is. |
| `medium` | Length (or shape) matches, and there is one obvious candidate. |
| `low` | Still possible, but there are other candidates, or the match is only a loose hint. |

A raw 32-character hex string, for example, could be MD5, NTLM, MD4 or RIPEMD-128. The tool lists the most common one first as `medium` and the rest as `low`.

## Requirements

- Python 3.10 or newer
- [rich](https://pypi.org/project/rich/)
- [pytest](https://pypi.org/project/pytest/) (only for running the tests)

## Installation

```bash
git clone https://github.com/rikuhakamaki/hash-identifier.git
cd hash-identifier

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 hash_id.py <hash> [--top N]
```

Wrap the hash in single quotes if it contains `$`, otherwise the shell will try to expand it.

| Option | Description |
|--------|-------------|
| `hash` | The hash string to identify |
| `--top N`, `-n N` | Show at most N candidates (default: 5) |

### Examples

```text
$ python3 hash_id.py 098f6bcd4621d373cade4e832627b4f6
                Candidates for: 098f6bcd4621d373cade4e832627b4f6
┏━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ algorithm  ┃ confidence ┃ reason                                              ┃
┡━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ MD5        │ medium     │ 32 hex chars - most likely candidate at this length │
│ NTLM       │ low        │ 32 hex chars - also possible at this length         │
│ MD4        │ low        │ 32 hex chars - also possible at this length         │
│ RIPEMD-128 │ low        │ 32 hex chars - also possible at this length         │
└────────────┴────────────┴─────────────────────────────────────────────────────┘
```

```text
$ python3 hash_id.py '$argon2id$v=19$m=65536,t=3,p=4$abc$def'
                  Candidates for: $argon2id$v=19$m=65536,t=3,p=4$abc$def
┏━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ algorithm ┃ confidence ┃ reason                                                        ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Argon2id  │ high       │ prefix '$argon2id$' - modern PHC string, the current standard │
└───────────┴────────────┴───────────────────────────────────────────────────────────────┘

Next step: try the matching cracker mode (see ../../..).
```

```text
$ python3 hash_id.py 'not a hash'; echo "exit code: $?"
No identification possible. Input did not match any known prefix, special format, or hex length.
exit code: 1
```

## Running the tests

```bash
pip install pytest
pytest -v
```

## Project structure

```text
hash-identifier/
├── hash_id.py          # the tool
├── test_hash_id.py     # pytest tests
├── requirements.txt
├── .gitignore
└── README.md
```

## How it works

`identify()` runs six steps in order and returns on the first one that matches:

1. Check the input against the prefix table (`high`)
2. Check special formats: NetNTLMv1/v2, MySQL5, DES crypt
3. If the input is pure hex, look up its length in the length table (`medium` for the first candidate, `low` for the rest)
4. If it looks like `$algo$...` but has no rule, report a generic PHC string (`low`)
5. If it looks like a JWT or base64, say it is not a hash (`low`)
6. Otherwise return an empty list

All the rules live in plain tables near the top of `hash_id.py`, so adding support for a new format usually takes one line.

## Taking it further

This tool is a starting point. Some directions to take it:

- **More formats.** Cisco type 5/7/9, PostgreSQL MD5, Oracle, MSSQL, Kerberos tickets, bcrypt variants, and so on
- **Cracker integration.** Print the matching hashcat mode or John the Ripper format next to each candidate, so the output can go straight into a cracking run
- **Machine-readable output.** A `--json` flag for use in scripts and pipelines
- **Batch mode.** Read hashes from a file or stdin and identify them all at once
- **Smarter detection.** Look at salt structure, character-set statistics or entropy to separate close candidates
- **Packaging.** Add a `pyproject.toml` so it installs as a real command
- **Automation.** GitHub Actions running `pytest`, `mypy` and `pylint` on every push
- **More tests.** Cover every branch, and use `pytest.mark.parametrize` to keep them short

## Disclaimer

Identifying a hash type is only a guess based on its shape. A matching length does not prove which algorithm was used. Use this tool only on data you are allowed to work with.

## Credits

Based on the hash-identifier project from [CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/foundations/hash-identifier).

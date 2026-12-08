import argparse		# handles flags like --top 3
import sys	# stderr and exit codes
from dataclasses import dataclass
from typing import Literal

from rich.console import Console	# colored terminal output
from rich.table import Table	# the results table


# Confidence level
# Literal instead of Enum: simpler for three fixed strings,
# an mypy catches typos like "hgih"
Confidence = Literal["high", "medium", "low"]


# Result type: what identify() returns from each guess
@dataclass(frozen = True, slots = True)
class HashCandidate:
    """
    One possible identification of a hash. string.

    algorithm:  name, e.g. "SHA-256" or "bcrypt"
    confidence: "high" = prefix match, "medium" = length match with
                one obvious candidate, "low" = length match with many
    reason:     why the guess fired, shown next to the algorithm
    """

    algorithm: str
    confidence: Confidence
    reason: str


# Prefix rules: the strongest signal. Each tuple is
# (prefix, algorithm, note for the reason field).
# Order matters: put specific prefixes before generic ones
# so '$argon2id$' gets checked before '$argon2'.
PREFIX_RULES: list[tuple[str, str, str]] = [
    # Argon2
    ("$argon2id$", "Argon2id", "modern PHC string, the current standard"),
    ("$argon2i$", "Argon2i", "PHC string, side-channel-resistant variant"),
    ("$argon2d$", "Argon2d", "PHC string, GPU-resistant variant"),

    # bcrypt
    ("$2y$", "bcrypt", "bcrypt PHC string, 2y variant (PHP)"),
    ("$2b$", "bcrypt", "bcrypt PHC string, 2b variant (current)"),
    ("$2a$", "bcrypt", "bcrypt PHC string, 2a variant (legacy)"),
    ("$2x$", "bcrypt", "bcrypt PHC string, 2x variant (legacy fix)"),

    # Unix crypt(3), used by /etc/shadow
    ("$6$", "SHA-512 crypt", "Unix crypt(3) using SHA-512 (default on Linux)"),
    ("$5$", "SHA-256 crypt", "Unix crypt(3) using SHA-256"),
    ("$1$", "MD5 crypt", "Unix crypt(3) using MD5 (legacy, weak)"),

    # Apache's htpasswd MD5 variant. This is what 'htpasswd -m' emits, so it
    # shows up far more often than $1$.
    ("$apr1$", "Apache MD5-crypt", "Apache htpasswd MD5 variant (`htpasswd -m`)"),

    # yescrypt — newer Linux default
    ("$y$", "yescrypt", "PHC string, modern Linux crypt successor"),

    # phpass (WordPress, phpBB)
    ("$P$", "phpass", "WordPress / phpBB password hash"),
    ("$H$", "phpass", "phpBB-style phpass variant"),

    # Drupal 7
    ("$S$", "Drupal 7 (SHA-512)", "Drupal 7 PHC-style hash"),

    # scrypt (some implementations)
    ("$7$", "scrypt", "scrypt PHC-style hash"),

    # Django
    ("pbkdf2_sha256$", "Django PBKDF2-SHA256", "Django default password hash"),
    ("pbkdf2_sha1$", "Django PBKDF2-SHA1", "Django legacy password hash"),
    ("bcrypt_sha256$", "Django bcrypt-SHA256", "Django bcrypt wrapper"),
    ("argon2$", "Django Argon2", "Django Argon2 wrapper"),

    # LDAP shemes, base64 payload after the marker
    ("{SSHA}", "LDAP SSHA", "LDAP salted SHA-1 (base64 payload)"),
    ("{SHA}", "LDAP SHA", "LDAP SHA-1 (base64 payload)"),
    ("{SMD5}", "LDAP SMD5", "LDAP salted MD5 (base64 payload)"),
    ("{MD5}", "LDAP MD5", "LDAP MD5 (base64 payload)"),
    ("{CRYPT}", "LDAP CRYPT", "LDAP wrapping a crypt(3) hash"),
]


# Length-and-hex rules: fallback when no prefix matched.
# Raw hash output has a fixed length, so N hex chars narrows down
# the algorithm. Each list is ordered by real-world prevalence:
# first item gets MEDIUM confidence, the rest LOW.

HEX_CHARSET: frozenset[str] = frozenset("0123456789abcdefABCDEF")

# Uppercase only. MySQL5 prints with '%02X', so lowercase input
# is rejected instead of being called MySQL5.
_HEX_UPPER_CHARSET: frozenset[str] = frozenset("0123456789ABCDEF")

# hex length -> candidate algorithms, most common first

HEX_LENGTH_RULES: dict[int, list[str]] = {
    # 16 hex = 64 bits. Only pre-4.1 MySQL OLD_PASSWORD() output,
    # still seen in CTFs and old breach dumps. The only other
    # 16-char option is CRC-64, which is rarer.
    16: ["MySQL323", "CRC-64"],

    # 32 hex = 128 bits
    32: ["MD5", "NTLM", "MD4", "RIPEMD-128"],

    # 40 hex =  160 bits
    40: ["SHA-1", "RIPEMD-160"],

    # 48 hex = 192 bits
    48: ["Tiger-192"],

    # 56 hex = 224 bits
    56: ["SHA-224", "SHA3-224"],

    # 64 hex = 256 bits
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256", "RIPEMD-256"],

    # 80 hex = 320 bits (uncommon)
    80: ["RIPEMD-320"],

    # 96 hex = 384 bits
    96: ["SHA-384", "SHA3-384"],

    # 128 hex = 512 bits
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
}


# Helpers

def _is_hex(text: str) -> bool:
    """True if text is non-empty and all hex digits."""
    # frozenset lookup is 0(1) per char
    return bool(text) and all(c in HEX_CHARSET for c in text)


# MySQL5: '*' + 40 uppercase hex chars. Named constants so the
# 41 in the check below isn't a magic number.
_MYSQL5_HEX_BODY_LENGTH = 40
_MYSQL5_TOTAL_LENGTH = _MYSQL5_HEX_BODY_LENGTH + 1


def _is_mysql5(text: str) -> bool:
    """
    True for MySQL5 format: '*' then 40 uppercase hex chars.

    MySQL5 stores SHA-1(SHA-1(password)) as uppercase hex with a
    leading '*'. Lowercase is rejected so hand-edited input doesn't
    get a confident HIGH verdict.
    """
    # Not body.isupper(): it returns False for all-digit strings
    # (no cased chars), which would wrongly reject valid hashes.
    if len(text) != _MYSQL5_TOTAL_LENGTH or not text.startswith("*"):
        return False
    body = text[1 :]
    return all(c in _HEX_UPPER_CHARSET for c in body)


# Traditional DES crypt: legacy /etc/passwd hashes, no prefix.
# Always 13 chars from the 64-char crypt(3) alphabet.
_DESCRYPT_CHARSET: frozenset[str] = frozenset(
    "./0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
)
_DESCRYPT_TOTAL_LENGTH = 13


def _is_descrypt(text: str) -> bool:
    """
    True for traditional 13-char DES crypt (legacy /etc/passwd).

    Mostly seen in retro CTFs, but hashcat still has a mode for it
    (1500). A match gets MEDIUM, not HIGH: any 13-char string in
    this charset could be something else, like a session ID.
    """
    return (
        len(text) == _DESCRYPT_TOTAL_LENGTH
        and all(c in _DESCRYPT_CHARSET for c in text)
    )


# identify()
# pylint flags too many returns/branches here. Deliberate: six
# linear steps that each return on a match, mirroring the docstring.
# Splitting into helpers would hide that flow.
# pylint: disable=too-many-return-statements,too-many-branches

def identify(raw_input: str) -> list[HashCandidate]:
    """Return ranked candidates for the algorithm behind raw_input.

    Whitespace is trimmed, then six steps run in order. The step
    comments in the body match this list:

    1. PREFIX_RULES: first matching prefix wins (HIGH).
    2. Special formats: NetNTLMv1/v2, MySQL5, DES crypt. Their
       shapes are distinctive, so they beat length matching.
    3. Pure hex: look up the length in HEX_LENGTH_RULES. First
       entry is MEDIUM, the rest LOW.
    4. '$algo$...' shape with no PREFIX_RULES match: generic PHC
       string, LOW.
    5. JWT ('eyJ...') or base64 blob ('+', '/', '='): flagged as
       not a hash, LOW.
    6. No match: empty list.

    Args:
        raw_input: the hash string. Case matters, since some
            algorithms output uppercase only.

    Returns:
        Possibly empty list, ordered by confidence (HIGH, MEDIUM,
        LOW), then by likelihood within each band.
    """

    text = raw_input.strip()

    if not text:
        return []


    # Step 1: prefix rules
    # A known prefix identifies the algorithm outright, so return
    # on the first match (HIGH).
    for prefix, algorithm, note in PREFIX_RULES:
        if text.startswith(prefix):
            return [
                HashCandidate(
                    algorithm = algorithm,
                    confidence = "high",
                    reason = f"prefix '{prefix}' - {note}",
                )
            ]

    # Step 2: special non-PHC formats

    # NetNTLMv1/v2: challenge-response records from Responder,
    # secretsdump, ntlmrelayx, etc., not true hashes. The '::' (empty
    # second field) is the giveaway. Check v2 first: its 32-hex hmac
    # at parts[4] is the cleanest test.
    if "::" in text and text.count(":") >= 4:
        parts = text.split(":")

        # v2: user::domain:challenge:hmac(32 hex):blob
        if (len(parts) >= 6 and len(parts[4]) == 32 and _is_hex(parts[4])):
            return [
                HashCandidate(
                    algorithm = "NetNTLMv2",
                    confidence = "high",
                    reason =
                    "user::domain:challenge:hmac(32 hex):blob shape",
                )
            ]

        # v1: user::domain:lmhash(48 hex):nthash(48 hex):challenge
        if (len(parts) >= 6 and len(parts[3]) == 48 and _is_hex(parts[3])):
            return [
                HashCandidate(
                    algorithm = "NetNTLMv1",
                    confidence = "high",
                    reason =
                    "user::domain:lm(48 hex):nt(48 hex):challenge shape",
                )
            ]

    # MySQL5: '*' + 40 uppercase hex chars
    if _is_mysql5(text):
        return [
            HashCandidate(
                algorithm = "MySQL5",
                confidence = "high",
                reason =
                "starts with '*' followed by 40 uppercase hex chars",
            )
        ]

    # Traditional DES crypt: no prefix, so only MEDIUM. The
    # 13-char shape isn't unique to DES crypt.
    if _is_descrypt(text):
        return [
            HashCandidate(
                algorithm = "DES crypt",
                confidence = "medium",
                reason =
                "13 chars in './0-9A-Za-z' - legacy /etc/passwd format",
            )
        ]


    # Step 3: length + hex charset
    if _is_hex(text):
        algorithms = HEX_LENGTH_RULES.get(len(text), [])
        candidates: list[HashCandidate] = []
        for index, algorithm in enumerate(algorithms):
        # First algorithm per length is MEDIUM, the rest LOW
            confidence: Confidence = "medium" if index == 0 else "low"
            label = (
            "most likely candidate at this length"
                if index == 0 else "also possible at this length"
            )
            candidates.append(
                HashCandidate(
                    algorithm = algorithm,
                    confidence = confidence,
                    reason = f"{len(text)} hex chars - {label}",
                )
            )
        return candidates


    # Step 4: generic PHC string fallback
    # '$<name>$...' with no PREFIX_RULES match is probably a PHC string
    # for an algorithm we have no rule for. Report it as LOW instead
    # of staying silent.
    if text.startswith("$"):
        # No second '$' means it's not PHC, so fall through
        rest = text[1 :]
        if "$" in rest:
            algo_name = rest.split("$", 1)[0]
            # PHC IDs are alphanumeric plus '-' and '_'. Anything else
            # is probably not PHC, so stay silent.
            if algo_name and all(c.isalnum() or c in "-_"
                                 for c in algo_name):
                return [
                    HashCandidate(
                        algorithm = f"PHC string ({algo_name})",
                        confidence = "low",
                        reason =
                        f"'${algo_name}$...' shape - generic PHC, no specific rule",
                    )
                ]


    # Step 5: not-a-hash hints
    # JWTs and base64 blobs get pasted into hash identifiers a lot.
    # A LOW hint beats a silent no-match.

    # JWT headers start with '{"', which base64-encodes to 'eyJ'
    if text.startswith("eyJ"):
        return [
            HashCandidate(
                algorithm = "JWT (not a hash)",
                confidence = "low",
                reason =
                "leading 'eyJ' is base64 of '{\"' - JWT, not a hash",
            )
        ]
    # Hex hashes never contain '+', '/' or '='. The length floor
    # avoids flagging short strings like "a+b=c".
    if any(c in text for c in "+/=") and len(text) > 8:
        return [
            HashCandidate(
                algorithm = "Base64 blob (not a hash)",
                confidence = "low",
                reason = "contains base64-only chars ('+', '/', '=')",
            )
        ]

    # Step 6: nothing matched. The CLI prints its own "could not identify" message.
    return []


# CLI - argparse + a rich table
def _build_argument_parser() -> argparse.ArgumentParser:
    """
    Build the argparse parser used by main().

    Separate function so tests can use it without running the CLI.
    """

    parser = argparse.ArgumentParser(
        prog = "hashid",
        description = (
	    "Identify a hash string by prefix, length, and charset. "
	    "Returns ranked candidates with confidence and reasoning."
        ),
    )

    parser.add_argument(
        "hash",
        help =
        "The hash string to identify (wrap in single quotes if it contains $).",
    )

    parser.add_argument(
        "--top",
        "-n",
        type = int,
        default = 5,
        help = "Show at most this many candidates (default: 5).",
    )

    return parser


def _render_table(
    raw_input: str,
    candidates: list[HashCandidate],
    console: Console,
) -> None:
    """Print the candidates as a table: algorithm, confidence, reason."""

    table = Table(
        title = f"Candidates for: {raw_input.strip()}",
        title_style = "bold cyan",
        show_lines = False,
    )
    table.add_column("algorithm", style = "bold white", no_wrap = True)
    table.add_column("confidence", no_wrap = True)
    table.add_column("reason", style = "dim")

    # Green -> yellow -> cyan reads as strong -> weaker -> weakest.
    # No red: that's reserved for the no-match error in main(), and
    # a red "low" would make valid guesses look like errors.
    confidence_colors: dict[Confidence,
                            str] = {
                                "high": "green",
                                "medium": "yellow",
                                "low": "cyan",
                            }

    for candidate in candidates:
        color = confidence_colors[candidate.confidence]
        table.add_row(
            candidate.algorithm,
            f"[{color}]{candidate.confidence}[/{color}]",
            candidate.reason,
        )

    console.print(table)


def main() -> int:
    """
    CLI entry point. Returns an exit code: 0 = ok, 1 = nothing found.

    Kept as a function so tests can import the module without
    running the CLI.
    """
    parser = _build_argument_parser()
    args = parser.parse_args()
    console = Console()

    candidates = identify(args.hash)

    if not candidates:
    # '[red]...[/red]' is rich's inline color markup
        console.print(
            "[red]No identification possible.[/red] "
            "Input did not match any known prefix, special format, "
            "or hex length."
        )

        return 1

    trimmed = candidates[: args.top]
    _render_table(args.hash, trimmed, console)

    # On a confident match, point the user at the cracker project
    if trimmed[0].confidence == "high":
        console.print(
            "\n[dim]Next step: try the matching cracker mode "
            "(see ../../..).[/dim]"     # Needs to be added manually, if user has a cracker project
        )
    return 0


# Only run main() when executed directly, not when imported by tests
if __name__ == "__main__":
    sys.exit(main())

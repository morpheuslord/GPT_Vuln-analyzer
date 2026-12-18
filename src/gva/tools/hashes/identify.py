"""Reading hash files and identifying hashes by prefix, length and character set.

Nothing here talks to a model or the network. A ``HashEntry`` keeps the raw hash text in
memory only: it is excluded from dumps and from ``repr`` so it cannot leak by accident.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from pydantic import BaseModel, Field

MAX_HASH_CHARS = 4096
MAX_ENTRIES = 200_000  # every entry becomes an observation; past this the rest is only counted
HEX = re.compile(r"^[0-9a-fA-F]+$")
B64 = r"[./A-Za-z0-9+]"
PHPASS_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
LOCKED_FIELDS = {"", "*", "!", "!!", "x", "NP", "LK", "*LK*"}
RAW_HEX = {
    16: [("mysql323", 0.4)],
    32: [("md5", 0.5), ("ntlm", 0.4), ("lm", 0.1)],
    40: [("sha1", 0.85)],
    56: [("sha224", 0.8)],
    64: [("sha256", 0.8), ("sha3-256", 0.1)],
    96: [("sha384", 0.8)],
    128: [("sha512", 0.8), ("sha3-512", 0.1)],
}
LDAP_SCHEMES = {
    "SHA": ("sha1", False), "SSHA": ("sha1", True), "MD5": ("md5", False), "SMD5": ("md5", True),
    "SHA256": ("sha256", False), "SSHA256": ("sha256", True), "SHA512": ("sha512", False),
    "SSHA512": ("sha512", True),
}  # fmt: skip


class HashEntry(BaseModel):
    """One hash from the input file. ``raw`` never leaves memory."""

    line_no: int
    raw: str = Field(repr=False, exclude=True)
    hint: str | None = None  # a format that fixes the scheme, for example "ntlm" from a pwdump line
    salt: str | None = Field(default=None, repr=False, exclude=True)  # from "hash:salt" lines


class ReadResult(BaseModel):
    """Entries read from a hash file, plus counts of the lines that were not kept."""

    entries: list[HashEntry] = []
    locked: int = 0
    oversized: int = 0
    over_limit: int = 0


class HashCandidate(BaseModel):
    """One possible scheme for a hash, with its parsed cost parameters."""

    scheme: str
    confidence: float
    salted: bool | None = None
    params: dict[str, int] = {}
    params_invalid: bool = False


class HashFileReader:
    """Reads bare hashes, ``user:hash`` lines, shadow files, pwdump lines and ``hash:salt`` pairs.

    Usernames are dropped on the spot; only the line number identifies an entry afterwards.
    """

    def read(self, text: str) -> ReadResult:
        result = ReadResult()
        for line_no, raw in enumerate(text.replace("\x00", "").splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if len(line) > MAX_HASH_CHARS:
                result.oversized += 1
                continue
            if len(result.entries) >= MAX_ENTRIES:
                result.over_limit += 1
                continue
            self._read_line(line, line_no, result)
        return result

    def _read_line(self, line: str, line_no: int, result: ReadResult) -> None:
        parts = line.split(":")
        if len(parts) == 1:
            result.entries.append(HashEntry(line_no=line_no, raw=line))
        elif len(parts) >= 4 and HEX.match(parts[3]) and len(parts[3]) == 32:
            # pwdump: user:rid:LM:NT:::
            result.entries.append(HashEntry(line_no=line_no, raw=parts[3], hint="ntlm"))
            if HEX.match(parts[2]) and len(parts[2]) == 32 and parts[2].lower() != EMPTY_LM:
                result.entries.append(HashEntry(line_no=line_no, raw=parts[2], hint="lm"))
        elif len(parts) == 2 and HEX.match(parts[0]) and len(parts[0]) in RAW_HEX and parts[1]:
            result.entries.append(HashEntry(line_no=line_no, raw=parts[0], salt=parts[1]))
        else:
            field = parts[1]
            is_mysql = re.fullmatch(r"\*[0-9A-Fa-f]{40}", field) is not None
            if field in LOCKED_FIELDS or (field.startswith(("!", "*")) and not is_mysql):
                result.locked += 1
            else:
                result.entries.append(HashEntry(line_no=line_no, raw=field))


def _int(text: str) -> int | None:
    """Parse a cost value; absurdly long numbers become ``None`` instead of huge integers."""
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 12 else None


class HashIdentifier:
    """Ranks the schemes a hash string could be."""

    def __init__(self) -> None:
        self._table = self._rules()

    def identify(self, entry: HashEntry) -> list[HashCandidate]:
        if entry.hint:
            return [HashCandidate(scheme=entry.hint, confidence=0.95, salted=False)]
        return self._identify(entry.raw, entry.salt is not None, unwrap=True)

    def _identify(self, raw: str, salted: bool, unwrap: bool) -> list[HashCandidate]:
        # ``unwrap`` allows one LDAP {CRYPT} wrapper; nested wrappers are not a real format and
        # would otherwise recurse once per wrapper.
        found = self._by_prefix(raw, unwrap)
        if not found:
            found = self._raw_hex(raw, salted)
        if not found and re.fullmatch(r"[./0-9A-Za-z]{13}", raw):
            found = [HashCandidate(scheme="descrypt", confidence=0.7, salted=True)]
        return sorted(found, key=lambda c: -c.confidence)

    def _by_prefix(self, raw: str, unwrap: bool) -> list[HashCandidate]:
        if raw[:7].upper() == "{CRYPT}":
            return self._identify(raw[7:], False, unwrap=False) if unwrap else []
        for pattern, build in self._table:
            match = pattern.match(raw)
            if match:
                return build(match)
        return []

    @staticmethod
    def _raw_hex(raw: str, salted: bool) -> list[HashCandidate]:
        if raw.startswith("*") and re.fullmatch(r"\*[0-9A-Fa-f]{40}", raw):
            return [HashCandidate(scheme="mysql5", confidence=0.95, salted=False)]
        if HEX.match(raw) and len(raw) in RAW_HEX:
            return [HashCandidate(scheme=s, confidence=c, salted=salted) for s, c in RAW_HEX[len(raw)]]
        return []

    def _rules(self) -> list[tuple[re.Pattern[str], Callable[[re.Match[str]], list[HashCandidate]]]]:
        crypt64 = "[./A-Za-z0-9]"
        argon = (
            r"^\$argon2(id|i|d)\$(?:v=(\d+)\$)?m=(\d+),t=(\d+),p=(\d+)(?:,[a-z]+=\d+)*"
            r"\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$"
        )
        table = [
            (r"^\$2([abxy])?\$(\d{2})\$" + crypt64 + "{53}$", self._bcrypt),
            (argon, self._argon2),
            (rf"^\$y\${crypt64}+\${crypt64}*\${crypt64}+$", lambda m: [self._plain("yescrypt", True)]),
            (r"^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$[./A-Za-z0-9+=]+\$[./A-Za-z0-9+=]+$", self._scrypt),
            (rf"^\$7\${crypt64}+$", lambda m: [self._plain("scrypt-crypt", True)]),
            (rf"^\$6\$(?:rounds=([^$]*)\$)?[^$]{{0,16}}\${crypt64}{{86}}$", lambda m: self._rounds("sha512crypt", m)),
            (rf"^\$5\$(?:rounds=([^$]*)\$)?[^$]{{0,16}}\${crypt64}{{43}}$", lambda m: self._rounds("sha256crypt", m)),
            (rf"^\$1\$[^$]{{0,8}}\${crypt64}{{22}}$", lambda m: [self._plain("md5crypt", True)]),
            (rf"^\$apr1\$[^$]{{0,8}}\${crypt64}{{22}}$", lambda m: [self._plain("apr1", True)]),
            (rf"^\$[PH]\$([./0-9A-Za-z]){crypt64}{{8}}{crypt64}{{22}}$", self._phpass),
            (rf"^\$pbkdf2(?:-(sha1|sha256|sha512))?\$(\d+)\${B64}+\${B64}+$", self._pbkdf2),
            (r"^pbkdf2_(sha1|sha256)\$(\d+)\$[^$]+\$[A-Za-z0-9+/=]+$", self._pbkdf2),
            (
                r"^(md5|sha1)\$([^$]*)\$[0-9a-f]{32,40}$",
                lambda m: [self._plain(f"django-{m.group(1)}", bool(m.group(2)), 0.9)],
            ),
            (r"^\{([A-Za-z0-9-]+)\}(.+)$", self._ldap),
        ]
        # ASCII mode: \d must not match other scripts' digits, which int() would then have to parse.
        return [(re.compile(pattern, re.ASCII), build) for pattern, build in table]

    @staticmethod
    def _plain(scheme: str, salted: bool | None, confidence: float = 0.98) -> HashCandidate:
        return HashCandidate(scheme=scheme, confidence=confidence, salted=salted)

    @staticmethod
    def _bcrypt(m: re.Match[str]) -> list[HashCandidate]:
        cost = int(m.group(2))
        bad = not 4 <= cost <= 31
        return [HashCandidate(scheme="bcrypt", confidence=0.99, salted=True, params={"cost": cost}, params_invalid=bad)]

    @staticmethod
    def _argon2(m: re.Match[str]) -> list[HashCandidate]:
        mem, time, par = (_int(m.group(i)) for i in (3, 4, 5))
        params = {k: v for k, v in (("m", mem), ("t", time), ("p", par)) if v is not None}
        bad = len(params) < 3 or any(v < 1 or v > 2**32 for v in params.values()) or (par or 0) > 2**24 - 1
        scheme = f"argon2{m.group(1)}"
        return [HashCandidate(scheme=scheme, confidence=0.99, salted=True, params=params, params_invalid=bad)]

    @staticmethod
    def _scrypt(m: re.Match[str]) -> list[HashCandidate]:
        ln, r, p = (_int(m.group(i)) for i in (1, 2, 3))
        params = {k: v for k, v in (("ln", ln), ("r", r), ("p", p)) if v is not None}
        bad = len(params) < 3 or not 1 <= (ln or 0) <= 63 or (r or 0) < 1 or (p or 0) < 1
        return [HashCandidate(scheme="scrypt", confidence=0.99, salted=True, params=params, params_invalid=bad)]

    @staticmethod
    def _rounds(scheme: str, m: re.Match[str]) -> list[HashCandidate]:
        if m.group(1) is None:
            return [HashCandidate(scheme=scheme, confidence=0.99, salted=True, params={"rounds": 5000})]
        rounds = _int(m.group(1))
        return [
            HashCandidate(
                scheme=scheme, confidence=0.99, salted=True,
                params={} if rounds is None else {"rounds": rounds}, params_invalid=rounds is None,
            )
        ]  # fmt: skip

    @staticmethod
    def _phpass(m: re.Match[str]) -> list[HashCandidate]:
        log2 = PHPASS_ALPHABET.index(m.group(1))
        bad = not 7 <= log2 <= 30
        params = {"log2_rounds": log2}
        return [HashCandidate(scheme="phpass", confidence=0.98, salted=True, params=params, params_invalid=bad)]

    @staticmethod
    def _pbkdf2(m: re.Match[str]) -> list[HashCandidate]:
        digest = m.group(1) or "sha1"
        iterations = _int(m.group(2))
        return [
            HashCandidate(
                scheme=f"pbkdf2-{digest}", confidence=0.98, salted=True,
                params={} if iterations is None else {"iterations": iterations},
                params_invalid=iterations is None or iterations < 1,
            )
        ]  # fmt: skip

    @staticmethod
    def _ldap(m: re.Match[str]) -> list[HashCandidate]:
        tag = m.group(1).upper()
        if tag in LDAP_SCHEMES:
            scheme, salted = LDAP_SCHEMES[tag]
            return [HashCandidate(scheme=f"ldap-{scheme}", confidence=0.95, salted=salted)]
        return []

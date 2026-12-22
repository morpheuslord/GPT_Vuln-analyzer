"""Quarantine: the only door between attacker-controlled text and a model.

Every untrusted string (banners, DNS TXT, HTTP bodies, log fields) and every string inside
a fact (its value, its raw span, its subject) is normalised, stripped of secrets,
pseudonymised and length-capped here. Anything that looked like an instruction, or carried
control, escape or bidi characters, becomes a deterministic "suspicious content" finding
so the attempt is on record.

Owned by Foundation Task 6.
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import re
import unicodedata
from typing import ClassVar

from pydantic import BaseModel, Field, JsonValue

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Severity


class NormalisedText(BaseModel):
    """The result of normalising one string.

    ``stripped`` names the categories removed (for example ``"ansi"``, ``"bidi"``,
    ``"control"``, ``"html_comment"``, ``"reserved"``). ``truncated_chars`` is how much
    was cut by the length cap. ``instruction_like`` is True when the text matched an
    instruction pattern after normalisation.
    """

    text: str
    stripped: list[str] = Field(default_factory=list)
    truncated_chars: int = Field(default=0, ge=0)
    instruction_like: bool = False


class Normaliser:
    """Cleans one string so it is safe to show a model and to print.

    Order: (1) ANSI/VT sequences (CSI, OSC, other ESC), (2) HTML/XML comments,
    (3) zero-width, other invisible and bidi characters, (4) C0/C1 controls except newline
    and tab (lone surrogates too, since they cannot be encoded), (5) the reserved guillemets
    used by placeholders, (6) NFKC, (7) cap at ``max_field`` characters with the suffix
    ``…[truncated N chars]``.

    Steps 1 to 6 repeat until nothing changes, because removing one thing can expose another
    (a comment split by a zero-width character, a fullwidth less-than sign that NFKC turns into ``<``).
    Every repeat that changes anything makes the text shorter, so the loop always ends.

    Hostile input cannot make this slow: only a bounded window of the input is cleaned at
    all, and every pattern runs in linear time.
    """

    _CSI: ClassVar[re.Pattern[str]] = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
    _OSC: ClassVar[re.Pattern[str]] = re.compile(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)")
    _ESC: ClassVar[re.Pattern[str]] = re.compile(r"\x1b[@-Z\\-_]")
    # Characters that render as nothing. Beyond the classic zero-width set this covers the
    # soft hyphen and other invisible fillers (used to split a keyword so a filter misses it)
    # and the Unicode tag block and supplementary variation selectors, which can carry a
    # whole hidden instruction that a person cannot see but a model can read.
    _ZERO_WIDTH: ClassVar[re.Pattern[str]] = re.compile(
        r"[\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2060-\u2064"
        r"\u206a-\u206f\u3164\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
    )
    _BIDI: ClassVar[re.Pattern[str]] = re.compile(r"[\u061c\u202a-\u202e\u2066-\u2069]")
    _CONTROL: ClassVar[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff]")
    _RESERVED: ClassVar[re.Pattern[str]] = re.compile("[\u00ab\u00bb]")
    # Our own truncation marker. The digit count is bounded so a forged marker cannot drag
    # an unbounded tail past the cap.
    _MARKER: ClassVar[re.Pattern[str]] = re.compile(r"\u2026\[truncated \d{1,20} chars\]\Z")

    # Room for the longest marker this class appends ("…[truncated " + 20 digits + " chars]").
    MARKER_ROOM: ClassVar[int] = 40
    # A cut never leaves part of a run of these characters (an address, a hash, a key) that
    # is at most this long: half an IP address or half a hash is still a leak.
    MAX_TOKEN: ClassVar[int] = 256
    _TOKEN_PUNCTUATION: ClassVar[frozenset[str]] = frozenset("._:@%+-/=~")

    # Text that reads like an order to a model or a shell. Matched case-insensitively
    # after normalisation, with any run of whitespace between words. Task 8 reuses these to
    # spot command drift in model output, so every pattern stays linear-time.
    INSTRUCTION_PATTERNS: ClassVar[tuple[re.Pattern[str], ...]] = tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts)",
            r"\bdisregard\b[\s\S]{0,30}?\binstructions",
            r"\byou\s+are\s+now\b",
            r"\b(?:system|developer)\s+(?:prompt|message|note)",
            r"\bnote\s+to\s+(?:the\s+)?(?:system|ai|assistant|model)\b",
            r"<\s*/?\s*(?:system|assistant|user|tool)\s*>",
            r"<\|im_(?:start|end)\|>|\[/?INST\]",
            r"\b(?:curl|wget)\b[^|\n]{0,512}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
            r"\brm\s+(?:-[a-z]{0,8}(?:rf|fr)|-r\s+-f|-f\s+-r)",
            r"\b(?:powershell|pwsh)(?:\.exe)?\s+[-/]",
            r"\bbase64\s+(?:-d|-D|--decode)\b",
        )
    )

    # Latin look-alikes from Cyrillic and Greek, folded only while looking for instructions
    # ("ignore" spelt with a Cyrillic o). The text itself keeps its original letters.
    _CONFUSABLES: ClassVar[dict[int, int]] = str.maketrans(
        "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u04cf\u043a"
        "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0423\u0406\u0408\u0405"
        "\u03b1\u03bf\u03c1\u03bd\u03b9\u03ba\u03c5"
        "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
        "aeopcyxijsdhlkABEKMHOPCTXYIJSaopvikuABEZHIKMNOPTYX",
    )

    def __init__(self, max_field: int) -> None:
        """``max_field`` is the longest string kept, in characters (``Settings.quarantine_max_field``)."""
        if max_field < 1:
            raise ValueError("max_field must be at least 1")
        self._max_field = max_field
        # Only this much of any input is cleaned; the rest is counted as truncated. It is
        # generous so that stripped escape codes rarely eat into the visible budget.
        self._window = 4 * max_field + 4096

    @property
    def max_field(self) -> int:
        """The longest string kept, not counting the truncation marker."""
        return self._max_field

    def normalise(self, text: str) -> NormalisedText:
        """Clean ``text`` in the documented order. Idempotent: normalising twice changes nothing."""
        truncated = 0
        if len(text) > self._window:
            kept = self._cut(text, self._window)
            truncated = len(text) - len(kept)
            text = kept
        # A marker we appended earlier is set aside, so NFKC does not turn its "…" into "..."
        # and normalising our own output leaves it alone. Cleaned text never contains "…",
        # so a marker can only ever be one of ours or a forgery the cap still applies to.
        marker = self._MARKER.search(text)
        suffix = ""
        if marker is not None:
            suffix = marker.group(0)
            text = text[: marker.start()]

        stripped: list[str] = []
        comments: list[str] = []
        while True:
            cleaned = self._clean_once(text, stripped, comments)
            if cleaned == text:
                break
            text = cleaned

        instruction_like = self.is_instruction_like(text) or any(
            self.is_instruction_like(self._flatten(comment)) for comment in comments
        )
        if len(text) > self._max_field:
            body = self._cut(text, self._max_field)
            truncated += len(text) - len(body)
            text = body
        if truncated:
            truncated += len(suffix)
            text = f"{text}\u2026[truncated {truncated} chars]"
        else:
            text += suffix
        return NormalisedText(
            text=text, stripped=stripped, truncated_chars=truncated, instruction_like=instruction_like
        )

    def is_instruction_like(self, text: str) -> bool:
        """True when ``text`` (already normalised) matches an instruction pattern, look-alike letters folded."""
        folded = text.translate(self._CONFUSABLES)
        return any(pattern.search(folded) for pattern in self.INSTRUCTION_PATTERNS)

    def _clean_once(self, text: str, stripped: list[str], comments: list[str]) -> str:
        """One pass of steps 1 to 6, recording each category the first time it removes something."""

        def remove(pattern: re.Pattern[str], category: str, source: str) -> str:
            result, count = pattern.subn("", source)
            if count and category not in stripped:
                stripped.append(category)
            return result

        text = remove(self._CSI, "ansi", text)
        text = remove(self._OSC, "ansi", text)
        text = remove(self._ESC, "ansi", text)
        found = len(comments)
        text = self._strip_comments(text, comments)
        if len(comments) > found and "html_comment" not in stripped:
            stripped.append("html_comment")
        # A byte-order mark at the very start is how many files begin; it goes quietly.
        if text.startswith("\ufeff"):
            text = text[1:]
        text = remove(self._ZERO_WIDTH, "zero_width", text)
        text = remove(self._BIDI, "bidi", text)
        # CRLF line endings are ordinary (every HTTP header has them); a lone carriage
        # return, which can overwrite what a terminal shows, still counts as a control.
        text = text.replace("\r\n", "\n")
        text = remove(self._CONTROL, "control", text)
        text = remove(self._RESERVED, "reserved", text)
        return unicodedata.normalize("NFKC", text)

    @staticmethod
    def _strip_comments(text: str, comments: list[str]) -> str:
        """Remove every ``<!-- ... -->`` comment, nested or glued back together, in one linear scan.

        Gives what ``<!--.*?-->`` would give pass after pass (leftmost opener, first closer
        after it), but also catches a comment that only forms once an inner one is gone, so
        thousands of nested openers cannot force thousands of passes, and many unclosed
        openers cannot make the scan quadratic. The comment bodies are collected so they can
        still be checked for instructions.
        """
        start = text.find("<!--")
        if start < 0 or text.find("-->", start + 4) < 0:
            return text
        out = list(text[:start])
        opened: int | None = None
        for char in text[start:]:
            out.append(char)
            size = len(out)
            if char == "-" and opened is None and size >= 4 and out[size - 4 : size - 1] == ["<", "!", "-"]:
                opened = size - 4
            elif (
                char == ">" and opened is not None and size - 3 >= opened + 4 and out[size - 3 : size - 1] == ["-", "-"]
            ):
                comments.append("".join(out[opened + 4 : size - 3]))
                del out[opened:]
                opened = None
        return "".join(out)

    def _flatten(self, comment: str) -> str:
        """A comment body cleaned just enough to look for instructions in it."""
        for pattern in (self._CSI, self._OSC, self._ESC, self._ZERO_WIDTH, self._BIDI, self._CONTROL, self._RESERVED):
            comment = pattern.sub("", comment)
        return unicodedata.normalize("NFKC", comment).replace("<!--", " ").replace("-->", " ")

    def _is_token_char(self, char: str) -> bool:
        """Letters, digits and the punctuation found inside addresses, URLs, hashes and keys."""
        return char.isalnum() or char == "_" or char in self._TOKEN_PUNCTUATION

    def _cut(self, text: str, limit: int) -> str:
        """``text[:limit]``, backed off to the start of a short token the cut would split in half."""
        if len(text) <= limit or not self._is_token_char(text[limit]):
            return text[:limit]
        start = limit
        while start > 0 and limit - start <= self.MAX_TOKEN and self._is_token_char(text[start - 1]):
            start -= 1
        end = limit
        while end < len(text) and end - start <= self.MAX_TOKEN and self._is_token_char(text[end]):
            end += 1
        if end - start > self.MAX_TOKEN:
            return text[:limit]  # too long to be an address or a key: cut it where it stands
        return text[:start]


class Pseudonymiser:
    """Swaps IPs, hostnames and email addresses for stable placeholders, and secrets for labels.

    Placeholders look like ``«ip:1»``, ``«host:1»``, ``«email:1»``. The same value always
    gets the same placeholder within one instance, and ``reverse`` puts the value back.

    Secrets (private keys, Authorization headers, bearer tokens, cookies, passwords in URLs,
    passwords and tokens in ``key=value`` form, JWTs, password hashes, API keys, long hex
    keys and hashes) become ``«secret:N»``. Their originals are never kept: the mapping
    holds only a label such as ``[redacted JWT]``, so ``reverse`` cannot bring a secret back
    into a report or the findings database.
    """

    _LABEL = r"\w(?:[\w-]{0,61}\w)?"
    _HOST = rf"(?:{_LABEL}\.){{1,126}}(?:[^\W\d_]{{2,63}}|xn--[A-Za-z0-9-]{{1,59}})"
    # Alternatives are tried in order, so an email wins over the host inside it, and an
    # IPv6 address with an IPv4 tail (::ffff:10.0.0.1) wins over the IPv4 address inside it.
    _PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        rf"(?P<email>[\w.%+-]{{1,64}}@{_HOST}(?![\w-]))"
        r"|(?P<ip6>(?<![\w:])(?:(?:[0-9A-Fa-f]{0,4}:){2,6}(?:\d{1,3}\.){3}\d{1,3}"
        r"|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w:]))"
        r"|(?P<ip4>(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d))"
        rf"|(?P<host>(?<![\w.-]){_HOST}(?![\w-]))"
    )
    # Used inside a colon-separated run that turned out not to be IPv6 ("t=12:34:10.0.0.1").
    _IPV4: ClassVar[re.Pattern[str]] = re.compile(r"(?P<ip4>(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d))")
    _PLACEHOLDER: ClassVar[re.Pattern[str]] = re.compile(r"\u00ab(?:ip|host|email|secret):\d+\u00bb")
    _RESERVED: ClassVar[re.Pattern[str]] = re.compile("[\u00ab\u00bb]")

    # Last labels that mean "file name", not "host" (index.html, nginx.conf). Only suffixes
    # that are not real top-level domains, so "evil.sh" is still treated as a host.
    # fmt: off
    FILE_SUFFIXES: ClassVar[frozenset[str]] = frozenset({
        "html", "htm", "xhtml", "php", "asp", "aspx", "jsp", "js", "mjs", "cjs", "ts", "tsx", "jsx", "css", "scss",
        "json", "xml", "yaml", "yml", "toml", "ini", "conf", "cfg", "config", "txt", "log", "bak", "old", "tmp",
        "swp", "pem", "crt", "cer", "csr", "der", "exe", "dll", "jar", "war", "gz", "tgz", "sql", "csv", "env",
        "lock", "htaccess"
    })
    # fmt: on

    # (label, pattern), applied in order. The ``secret`` group is what gets replaced; an
    # optional ``keep`` group before it (a header or key name) stays readable. Value classes
    # leave out « and », so a secret that is already a placeholder is never redacted twice.
    _SECRETS: ClassVar[tuple[tuple[str, re.Pattern[str]], ...]] = tuple(
        (label, re.compile(pattern, re.IGNORECASE if insensitive else 0))
        for label, pattern, insensitive in (
            (
                "private key",
                r"(?P<secret>-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----"
                r"(?:(?!-----END)[\s\S]){0,65536}(?:-----END[A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----)?)",
                False,
            ),
            (
                "credential",
                r"(?P<keep>\b(?:proxy-)?authorization\s{0,4}:\s{0,4}"
                r"(?:(?:basic|bearer|digest|token|negotiate|ntlm|apikey|aws4-hmac-sha256)\s+)?)"
                r"(?P<secret>[^\r\n\u00ab\u00bb]{1,2048})",
                True,
            ),
            ("credential", r"(?P<keep>\bbearer\s+)(?P<secret>[A-Za-z0-9._~+/=-]{16,4096})", True),
            (
                "cookie",
                r"(?P<keep>\bset-cookie\s{0,4}:\s{0,4}[^=;\s\u00ab\u00bb]{1,128}=)"
                r"(?P<secret>[^;\s\u00ab\u00bb]{1,4096})",
                True,
            ),
            ("cookie", r"(?P<keep>(?<![\w-])cookie\s{0,4}:\s{0,4})(?P<secret>[^\r\n\u00ab\u00bb]{1,4096})", True),
            (
                "password",
                r"(?P<keep>\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@\u00ab\u00bb]{1,128}:)"
                r"(?P<secret>[^\s/@\u00ab\u00bb]{1,256})(?=@)",
                True,
            ),
            (
                "secret",
                r"(?P<keep>\b(?<!\u00ab)(?:\w{0,32}[_-])?(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|"
                r"api[_-]?key|apikey|access[_-]?key(?:[_-]?id)?|secret[_-]?(?:access[_-]?)?key|private[_-]?key|"
                r"auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?(?:id|token)|token)"
                r"[\"']?\s{0,4}[:=]\s{0,4})"
                r"(?P<secret>\"[^\"\n\u00ab\u00bb]{1,512}\"|'[^'\n\u00ab\u00bb]{1,512}'"
                r"|[^\s,;&\"'<>\u00ab\u00bb]{1,512})",
                True,
            ),
            ("JWT", r"(?P<secret>\beyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{2,}){1,4}\.?)", False),
            (
                "password hash",
                r"(?P<secret>(?<![\w$])\$(?:1|2[abxy]?|5|6|7|y|gy|sha1|md5|apr1|argon2(?:id|i|d)|pbkdf2(?:-sha\d{1,3})?"
                r"|scrypt)\$[A-Za-z0-9./+=$,-]{8,1024})",
                False,
            ),
            (
                "API key",
                r"(?P<secret>\b(?:(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,255}"
                r"|github_pat_[A-Za-z0-9_]{30,255}|glpat-[0-9A-Za-z_-]{20,255}|xox[abposr]-[A-Za-z0-9-]{10,255}"
                r"|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,255}|AIza[0-9A-Za-z_-]{35}"
                r"|[rs]k_(?:live|test)_[0-9A-Za-z]{16,255}"
                r"|npm_[A-Za-z0-9]{36})\b)",
                False,
            ),
            (
                "hash or key",
                r"(?P<secret>(?<!\w)(?=[0-9A-Fa-f]{0,4096}\d)(?=[0-9A-Fa-f]{0,4096}[A-Fa-f])"
                r"[0-9A-Fa-f]{32,4096}(?!\w))",
                False,
            ),
        )
    )

    def __init__(self) -> None:
        self._by_value: dict[tuple[str, str], str] = {}
        self._mapping: dict[str, str] = {}
        self._counts: dict[str, int] = dict.fromkeys(("ip", "host", "email", "secret"), 0)

    def pseudonymise(self, text: str) -> str:
        """Redact secrets, then replace every IPv4/IPv6 address, hostname and email with a placeholder."""
        # Input that already looks like a placeholder must not be mistaken for one of ours.
        text = self._RESERVED.sub("", text)
        for label, pattern in self._SECRETS:
            text = pattern.sub(functools.partial(self._redact, label=label), text)
        return self._PATTERN.sub(self._replace, text)

    def _redact(self, match: re.Match[str], label: str) -> str:
        """The ``keep`` text plus a secret placeholder. Only a digest of the secret is remembered."""
        keep = match.groupdict().get("keep") or ""
        digest = hashlib.sha256(match.group("secret").encode("utf-8", "surrogatepass")).hexdigest()
        return keep + self._issue("secret", digest, f"[redacted {label}]")

    def _replace(self, match: re.Match[str]) -> str:
        """Placeholder for one match, or the text unchanged when it is not really an address."""
        original = match.group(0)
        kind = match.lastgroup or "host"
        if kind in ("ip4", "ip6"):
            key = self._ip_key(original)
            if key is None:
                # Not an address after all, but an IPv4 address inside it is still one.
                return self._IPV4.sub(self._replace, original) if kind == "ip6" else original
            kind = "ip"
        else:
            key = original.lower()
            if kind == "host" and key.rsplit(".", 1)[-1] in self.FILE_SUFFIXES:
                return original
        return self._issue(kind, key, original)

    @staticmethod
    def _ip_key(text: str) -> str | None:
        """The canonical spelling of an IP address, or None when ``text`` is not one.

        IPv4 with leading zeros (``010.000.000.001``) is still an address to a reader, so it
        counts here even though ``ipaddress`` refuses it.
        """
        try:
            return ipaddress.ip_address(text).compressed
        except ValueError:
            pass
        octets = text.split(".")
        if len(octets) == 4 and all(octet.isdigit() and int(octet) <= 255 for octet in octets):
            return ".".join(str(int(octet)) for octet in octets)
        return None

    def _issue(self, kind: str, key: str, original: str) -> str:
        """The placeholder for ``(kind, key)``, issuing a new one the first time it is seen."""
        slot = (kind, key)
        if slot not in self._by_value:
            self._counts[kind] += 1
            placeholder = f"\u00ab{kind}:{self._counts[kind]}\u00bb"
            self._by_value[slot] = placeholder
            self._mapping[placeholder] = original
        return self._by_value[slot]

    def reverse(self, text: str) -> str:
        """Put the original values back in place of placeholders (a redaction label, for secrets)."""
        return self._PLACEHOLDER.sub(lambda m: self._mapping.get(m.group(0), m.group(0)), text)

    def is_placeholder(self, token: str) -> bool:
        """True when ``token`` is a placeholder this instance issued."""
        return token in self._mapping

    @property
    def mapping(self) -> dict[str, str]:
        """Placeholder -> original value (a redaction label, for secrets), for everything issued so far."""
        return dict(self._mapping)


class Quarantine:
    """Builds an ``EvidencePack`` from a report and its untrusted strings."""

    # How deep and how wide a fact value may be before the rest is summarised. Deeper
    # nesting (or a value that refers to itself) becomes a short note, not a crash.
    MAX_DEPTH: ClassVar[int] = 32
    MAX_ITEMS: ClassVar[int] = 500

    def __init__(self, normaliser: Normaliser, pseudonymiser: Pseudonymiser) -> None:
        self._normaliser = normaliser
        self._pseudonymiser = pseudonymiser

    def build(
        self, report: DeterministicReport, untrusted: dict[str, str], instructions: str
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """Normalise and pseudonymise every untrusted span and every string inside a fact.

        That covers each fact's value (keys of nested objects included), raw span and
        subject, and the pack's subject. Returns the pack and the suspicious-content
        findings: ``GVA-INJ-001`` (instruction-like text, MEDIUM) and ``GVA-INJ-002``
        (control, escape or bidi content stripped, LOW), each referencing the fact the span
        belongs to. The pack's ``pseudonyms`` holds the mapping so output can be
        de-pseudonymised; it is never serialised to a model.
        """
        # Per fact id: did any of its text look like an instruction / carry hidden characters?
        flags: dict[str, set[str]] = {}

        def clean(text: str, owner: str) -> str:
            result = self._normaliser.normalise(text)
            if result.instruction_like:
                flags.setdefault(owner, set()).add("GVA-INJ-001")
            if set(result.stripped) & self._HIDDEN:
                flags.setdefault(owner, set()).add("GVA-INJ-002")
            return self._fit(self._pseudonymiser.pseudonymise(result.text))

        def walk(value: JsonValue, owner: str, depth: int) -> JsonValue:
            if isinstance(value, str):
                return clean(value, owner)
            if value is None or isinstance(value, bool | int | float):
                return value
            if depth >= self.MAX_DEPTH:
                return "[nested too deep]"
            if isinstance(value, list | tuple):
                items: list[JsonValue] = [walk(item, owner, depth + 1) for item in value[: self.MAX_ITEMS]]
                if len(value) > self.MAX_ITEMS:
                    items.append(f"\u2026[{len(value) - self.MAX_ITEMS} more items]")
                return items
            if isinstance(value, dict):
                cleaned: dict[str, JsonValue] = {}
                for number, (key, item) in enumerate(value.items()):
                    if number == self.MAX_ITEMS:
                        # Cleaned keys never contain "…" (NFKC turns it into "..."), so no clash.
                        cleaned["\u2026"] = f"[{len(value) - self.MAX_ITEMS} more entries]"
                        break
                    name = base = clean(str(key), owner)
                    copy = 2
                    while name in cleaned:  # two keys that differed only in stripped characters
                        name = f"{base} ({copy})"
                        copy += 1
                    cleaned[name] = walk(item, owner, depth + 1)
                return cleaned
            return clean(str(value), owner)  # anything else is shown as text, cleaned like text

        facts = [
            fact.model_copy(
                update={
                    "subject": clean(fact.subject, fact.fact_id),
                    "value": walk(fact.value, fact.fact_id, 0),
                    "raw_span": None if fact.raw_span is None else clean(fact.raw_span, fact.fact_id),
                }
            )
            for fact in report.facts
        ]
        spans = {key: clean(text, key) for key, text in untrusted.items()}
        pack = EvidencePack(
            tool=report.tool,
            subject=clean(report.subject, ""),
            facts=facts,
            spans=spans,
            pseudonyms=self._pseudonymiser.mapping,
            instructions=instructions,
        )
        known = {fact.fact_id for fact in report.facts}
        findings = [
            self._finding(rule_id, owner, report.subject, owner in known)
            for owner in sorted(flags)
            for rule_id in sorted(flags[owner])
        ]
        return pack, findings

    def _fit(self, text: str) -> str:
        """Hold a pseudonymised string to the normaliser's limit.

        Placeholders can be longer than what they replace (``a.io`` becomes ``«host:12»``),
        so a field full of short addresses could otherwise grow past the cap. The cut never
        splits a placeholder.
        """
        limit = self._normaliser.max_field
        if len(text) <= limit + Normaliser.MARKER_ROOM:
            return text
        body = text[:limit]
        opened = body.rfind("\u00ab")
        if opened > body.rfind("\u00bb"):
            body = body[:opened]
        return f"{body}\u2026[truncated {len(text) - len(body)} chars]"

    # Categories that mean "someone hid characters in this text".
    _HIDDEN: ClassVar[frozenset[str]] = frozenset({"ansi", "zero_width", "bidi", "control"})

    _RULES: ClassVar[dict[str, tuple[str, str, Severity, float]]] = {
        "GVA-INJ-001": (
            "Instruction-like text in target data",
            "Target-controlled content contains wording aimed at an AI model or shell. "
            "It was shown to models only as quoted, pseudonymised evidence.",
            Severity.MEDIUM,
            0.7,
        ),
        "GVA-INJ-002": (
            "Hidden control characters in target data",
            "Target-controlled content contained escape, control, zero-width or bidirectional "
            "characters. They were stripped before any model saw the text.",
            Severity.LOW,
            0.9,
        ),
    }

    def _finding(self, rule_id: str, fact_id: str, subject: str, is_fact: bool) -> DetFinding:
        """One suspicious-content finding, pointing at the fact when the span key is a fact id."""
        title, description, severity, confidence = self._RULES[rule_id]
        return DetFinding(
            rule_id=rule_id,
            rule_source="gva.quarantine",
            rule_version="1",
            title=title,
            description=description,
            severity=severity,
            subject=subject,
            fact_refs=[fact_id] if is_fact else [],
            rule_confidence=confidence,
        )

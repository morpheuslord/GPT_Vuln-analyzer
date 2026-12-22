"""Checks every claim a model makes before GVA accepts it.

A claim is rejected (``ModelRetry`` with the list of problems) when it cites evidence that is
not in the pack, or names something a model may only repeat, never invent: a CVE, CWE, CPE,
ATT&CK, GHSA, OSV-style advisory or ASN identifier, a package to install, a host, IP address
or email address, a count, a score, a CVSS vector, coordinates or a place. Each is accepted
only when it appears in the evidence the model was shown (or, for CVE/CWE/ATT&CK, in intel;
for hosts and IPs, inside the scope). Deprecated advice and shell-like command text are
rejected too. A ``DISPUTE`` must cite facts that exist; ``ADD`` and ``REFINE`` must carry a
claim; every other stance must point at a deterministic finding the model was shown. A claim
with no evidence refs is allowed but later kept as a hypothesis.

Model text is read the way a person reads it: look-alike letters, invisible characters,
unusual dashes and dots, defanged hosts (``evil[.]example``) and Markdown escapes are undone
first, so they cannot hide an identifier, a host or a command from these checks.

Severity is not judged here: the aggregator never lets a model lower a deterministic
severity or remove a deterministic finding, whatever the model answers.

Pydantic AI reads the annotations of these methods at runtime (they are registered as output
validators), so the model types are imported for real, not only for type checking.
"""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, TypeVar

from pydantic import BaseModel
from pydantic_ai import ModelRetry

from gva.core.evidence import DetFinding, EvidencePack
from gva.core.findings import BlindAnalysis, Claim, Reconciliation, Stance
from gva.errors import GVAError
from gva.llm.quarantine import Normaliser

if TYPE_CHECKING:
    from gva.intel.lookup import IntelLookup
    from gva.intel.standards import Standards
    from gva.scope import ScopeGuard

OutputT = TypeVar("OutputT", bound=BaseModel)


class ModelText:
    """Reads text written by a model the way a person would, and lists what it names.

    ``canonical`` undoes tricks that change how text looks to a regex but not to a reader;
    ``fold`` goes further for command and identifier checks (look-alike letters, shell quotes).
    The other methods pull out identifiers, hosts, emails, numbers and so on. Everything here
    is stateless, so ``ClaimValidator`` uses it both to index the evidence and to read answers.
    """

    # Identifiers a model may only repeat, never invent. Separators are matched loosely
    # ("CVE 2021 41773", "CVE_2021-41773") so a reworded ID cannot slip past.
    IDENTIFIER_PATTERNS: ClassVar[dict[str, re.Pattern[str]]] = {
        "cve": re.compile(r"\bCVE[\s_-]{0,3}(\d{4})[\s_-]{1,3}(\d{4,})", re.IGNORECASE),
        "cwe": re.compile(r"\bCWE[\s_-]{0,3}(?:ID[\s_-]{0,3})?(\d+)", re.IGNORECASE),
        "cpe": re.compile(r"\bcpe:(?:2\.3:|/)[^\s,;)\]}'\"<>]+", re.IGNORECASE),
        "attack": re.compile(r"\b(?:TA\d{4}|T\d{4}(?:\.\d{3})?)(?!\d)", re.IGNORECASE),
        "ghsa": re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.IGNORECASE),
        "advisory": re.compile(
            r"\b(?:(?:PYSEC|RUSTSEC|GO|OSV|GSD|MAL)-\d{4}-\d+|(?:DSA|DLA|USN)-\d{3,5}-\d+"
            r"|(?:RHSA|RHBA|RHEA|ALSA|ELSA)-\d{4}:\d+|SNYK-[A-Z0-9]+(?:-[A-Z0-9_.]+)*-\d+)\b",
            re.IGNORECASE,
        ),
        "purl": re.compile(r"\bpkg:[a-z][a-z0-9.+-]*/[^\s,;)\]}'\"<>]+", re.IGNORECASE),
        # Autonomous system numbers say where a network is. Upper-case "AS" only, so "as 2021" stays English.
        "asn": re.compile(r"\bAS(\d{1,10})\b"),
    }

    # Install commands name a package the user would fetch; that package must be in the evidence.
    INSTALL: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:pip3?|pipx|uv\s+pip|npm|yarn|pnpm|gem|cargo|go|composer|nuget|dotnet\s+add\s+package|apt(?:-get)?|"
        r"yum|dnf|zypper|apk|brew|choco|winget|conda)\s+(?:install|add|get|require|i)\b((?:\s+-\S*)*)\s+([\w@][\w.@/+-]*)",
        re.IGNORECASE,
    )

    # Command drift beyond the quarantine's instruction list: piping into an interpreter,
    # download-and-run, reverse shells and the like. Matched on folded text, case-insensitively.
    # A pipe followed by another "|" is a Markdown table cell, not a command.
    DRIFT_PATTERNS: ClassVar[tuple[re.Pattern[str], ...]] = tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|z|k|da|tc|c|fi)?sh\b(?!\s*\|)",
            r"\|\s*(?:sudo\s+)?(?:/\S*/)?(?:python[\d.]*|perl|ruby|php|node|lua|iex|invoke-expression)\b(?!\s*\|)",
            r"[<$]\(\s*(?:curl|wget|fetch)\b",
            r"\b(?:ba|z|k|da)?sh\s+-[a-z]*[ci]\b",
            r"\b(?:python[\d.]*|perl|ruby|node)\s+-[a-z]*[ce]\b",
            r"\b(?:invoke-expression|iex)\s*[($]",
            r"\b(?:invoke-webrequest|iwr)\s+-?\S*https?:",
            r"\.download(?:string|file)\s*\(",
            r"/dev/(?:tcp|udp)/",
            r"\b(?:nc|ncat|netcat)\b[^\n]{0,40}\s-[a-z]*e\b",
            r"\bchmod\s+[ugoa]*\+x\b",
            r"\bcertutil(?:\.exe)?\s+-urlcache\b",
            r":\(\)\s*\{.{0,10}\};",
            r"\bdd\s+if=\S+\s+of=/dev/",
            r"\bmkfs(?:\.\w+)?\s+/dev/",
        )
    )

    # Placeholders issued by the pseudonymiser, e.g. «host:3». Every «...» token is checked.
    PLACEHOLDER: ClassVar[re.Pattern[str]] = re.compile(r"«[^«»]{0,40}»")

    # Address candidates only: each match is confirmed with ``ipaddress`` before it counts.
    IPV4: ClassVar[re.Pattern[str]] = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
    IPV6: ClassVar[re.Pattern[str]] = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
    EMAIL: ClassVar[re.Pattern[str]] = re.compile(r"(?<![\w.%+-])[\w.%+-]{1,64}@(?:[\w-]{1,63}\.)+[\w-]{2,63}\b")

    # Dotted names ending in an alphabetic or punycode label. Unicode letters are allowed so IDN
    # hosts such as "bücher.example.net" are caught whole, not as a shorter ASCII tail.
    HOSTNAME: ClassVar[re.Pattern[str]] = re.compile(
        r"(?<![\w.-])(?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+(?:[^\W\d_]{2,63}|xn--[a-z0-9-]{1,59})(?![\w-])",
        re.IGNORECASE,
    )

    # Last labels that mean "file name", not "host" (index.html, app.min.js, web.config).
    # Only suffixes that are not real top-level domains, so "evil.sh" still counts as a host.
    # fmt: off
    FILE_SUFFIXES: ClassVar[frozenset[str]] = frozenset({
        "html", "htm", "xhtml", "php", "asp", "aspx", "jsp", "js", "mjs", "cjs", "ts", "tsx", "jsx", "css", "scss",
        "json", "jsonl", "ndjson", "xml", "yaml", "yml", "toml", "ini", "conf", "cfg", "config", "properties",
        "txt", "log", "bak", "old", "tmp", "swp", "pem", "crt", "cer", "csr", "der", "exe", "dll", "jar", "war",
        "gz", "tgz", "bz2", "xz", "sql", "csv", "env", "lock", "htaccess", "pcap", "pcapng", "evtx", "tf",
        "tfstate", "tfvars", "hcl", "rules", "yar", "yara", "java", "cpp", "hpp", "rb", "ps1", "bat"
    })
    # fmt: on

    # Product names that look like hosts but are not meant as targets.
    NOT_HOSTS: ClassVar[frozenset[str]] = frozenset({"asp.net", "ado.net", "vb.net", "socket.io"})

    # Scores, counts, coordinates and places, matched on canonical text. Each value must be in the evidence.
    # The optional version is atomic, so "CVSS 3.1" never gives "3.1" back as if it were a score.
    SCORE: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:cvss(?>(?:\s*v?[234]\.[01](?![\d.]))?)|epss|ssvc|(?:base|risk|severity|threat|exploitability)\s+score|"
        r"score|rating|percentile|probability)\b(?:\s+(?:of|is|was|at))?\s*[:=]?\s*(\d+(?:\.\d+)?)(?!\.?\d)(?!/)"
        r"\s*(%?)(?!\s*(?:\w+\s+)?(?:score|vector|rating)\b)",
        re.IGNORECASE,
    )
    SCORE_BEFORE: ClassVar[re.Pattern[str]] = re.compile(
        r"(?<![\w.:])(?<!cvss )(?<!cvss v)(?<!cvssv)(\d+(?:\.\d+)?)\s*(%?)\s+(?:(?:cvss|epss)\b|(?:\w+\s+)?score\b)",
        re.IGNORECASE,
    )
    CVSS_VECTOR: ClassVar[re.Pattern[str]] = re.compile(r"\b(?:CVSS:\d\.\d/)?AV:[NALP]/AC:[LH]/[A-Z:/]+", re.IGNORECASE)
    COUNT: ClassVar[re.Pattern[str]] = re.compile(
        r"(?<![\w.,/:-])(\d{1,3}(?:,\d{3})+|\d+)(?![\w.,]?\d)\s+(?:[a-z-]+\s+){0,2}?"
        r"(?:hosts?|servers?|machines?|devices?|systems?|ips?|ip\s+addresses|addresses|ports?|services?|users?|"
        r"accounts?|requests?|attempts?|events?|connections?|packets?|sessions?|records?|times|failures?|logins?|"
        r"domains?|subdomains?|endpoints?|buckets?|objects?|keys?|findings?|vulnerabilit(?:y|ies)|cves?|"
        r"instances?|credentials?|passwords?|hashes|files?|alerts?|entries|lines|occurrences|queries|emails?|"
        r"messages?|tokens?|certificates?|principals?|roles?|resources?|clients?|victims?|bytes|kb|mb|gb)\b",
        re.IGNORECASE,
    )
    COORDINATES: ClassVar[re.Pattern[str]] = re.compile(r"(?<![\w.])(-?\d{1,2}\.\d{2,})\s*[,;/]\s*(-?\d{1,3}\.\d{2,})")
    # "located in Frankfurt", "Hosted in Germany": the place must come from the evidence (geo facts).
    LOCATION: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?i:located|based|hosted|situated|geolocated|originat(?:es|ed|ing))\s+(?i:[a-z]+\s+){0,2}?"
        r"(?i:in|at|from|near)\s+(?i:the\s+)?([A-Z][\w'-]+(?:[ -][A-Z][\w'-]+){0,3})"
    )
    # Numbers standing on their own: "f2" or "o3" (IDs) do not make 2 or 3 a known count.
    NUMBER: ClassVar[re.Pattern[str]] = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)*")

    # How the text is cleaned before matching.
    _INVISIBLE: ClassVar[re.Pattern[str]] = re.compile(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
        r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
        r"\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
    )
    _PUNCTUATION: ClassVar[dict[int, str]] = str.maketrans(
        {
            **dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2043\u2212\ufe58\ufe63\uff0d", "-"),
            **dict.fromkeys("\u3002\uff0e\uff61\u2024\ufe52\u0701\u0702", "."),
            **dict.fromkeys("\u2215\u2044\uff0f", "/"),
            **dict.fromkeys("\uff1a\ufe55\u2236", ":"),
            **dict.fromkeys("\uff20\ufe6b", "@"),
        }
    )
    _DEFANG: ClassVar[tuple[tuple[re.Pattern[str], str], ...]] = (
        (re.compile(r"\s?[\[({]\s*(?:\.|dot)\s*[\])}]\s?", re.IGNORECASE), "."),
        (re.compile(r"[\[({]\s*:\s*[\])}]"), ":"),
        (re.compile(r"\s?[\[({]\s*(?:@|at)\s*[\])}]\s?", re.IGNORECASE), "@"),
        (re.compile(r"\bhxxp(s?)(?=:|\[)", re.IGNORECASE), r"http\1"),
        # "*.evil.example" names evil.example; any other asterisk or backslash is Markdown.
        (re.compile(r"(?<![\w.])\*\."), ""),
        (re.compile(r"[*\\]"), ""),
    )
    _SPACES: ClassVar[re.Pattern[str]] = re.compile(r"\s+")
    _SHELL_QUOTES: ClassVar[re.Pattern[str]] = re.compile(r"[\"'^`]")
    # Cyrillic and Greek letters that look like Latin ones ("\u0441url" for "curl", "\u0421VE" for
    # "CVE"). The look-alikes are written as escapes so the source stays plain ASCII; the
    # comment on each line names, in order, the Latin letters that line's look-alikes become.
    _CONFUSABLES: ClassVar[dict[int, int]] = str.maketrans(
        (
            "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456"  # aeopcyxi (Cyrillic)
            "\u0458\u0455\u0501\u04cf\u04bb\u051b\u051d\u0475"  # jsdlhqwv (Cyrillic)
            "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420"  # ABEKMHOP (Cyrillic)
            "\u0421\u0422\u0425\u0423\u0405\u0406\u0408\u050c"  # CTXYSIJG (Cyrillic)
            "\u03b1\u03b5\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4"  # aeikvopt (Greek)
            "\u03c5\u03c7\u0391\u0392\u0395\u0396\u0397\u0399"  # uxABEZHI (Greek)
            "\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7"  # KMNOPTYX (Greek)
        ),
        "aeopcyxijsdlhqwvABEKMHOPCTXYSIJGaeikvoptuxABEZHIKMNOPTYX",
    )

    @classmethod
    def canonical(cls, text: str) -> str:
        """``text`` as a reader sees it: NFKC, no invisible characters, plain dots and dashes,
        defanged hosts restored, Markdown escapes removed and whitespace collapsed."""
        text = unicodedata.normalize("NFKC", cls._INVISIBLE.sub("", text))
        # NFKC can turn one invisible character into another, so strip again.
        text = cls._INVISIBLE.sub("", text).translate(cls._PUNCTUATION)
        for pattern, replacement in cls._DEFANG:
            text = pattern.sub(replacement, text)
        return cls._SPACES.sub(" ", text).strip()

    @classmethod
    def fold(cls, canonical: str) -> str:
        """Canonical text with look-alike letters made Latin and shell quoting removed
        (``c'u'rl``, ``c^url``), for command and identifier checks only. Never use it for
        hosts: a look-alike host is a different host."""
        return cls._SHELL_QUOTES.sub("", canonical.translate(cls._CONFUSABLES))

    @classmethod
    def identifiers(cls, folded: str) -> set[tuple[str, str]]:
        """Every identifier in ``folded`` as ``(kind, canonical value)``, upper-cased so case never matters."""
        found: set[tuple[str, str]] = set()
        for kind, pattern in cls.IDENTIFIER_PATTERNS.items():
            for match in pattern.finditer(folded):
                found.add((kind, cls._identifier(kind, match)))
        return found

    @staticmethod
    def _identifier(kind: str, match: re.Match[str]) -> str:
        """One canonical spelling per identifier: ``CVE-2021-41773``, ``CWE-22`` (no leading zeros), ``AS13335``."""
        if kind == "cve":
            return f"CVE-{match.group(1)}-{match.group(2)}"
        if kind == "cwe":
            return f"CWE-{int(match.group(1))}"
        if kind == "asn":
            return f"AS{int(match.group(1))}"
        return match.group(0).rstrip(".,:;-").upper()

    @classmethod
    def drift(cls, folded: str) -> Iterator[str]:
        """The text of each instruction or command pattern found in ``folded``."""
        for pattern in (*Normaliser.INSTRUCTION_PATTERNS, *cls.DRIFT_PATTERNS):
            if match := pattern.search(folded):
                yield match.group(0)

    @classmethod
    def packages(cls, folded: str) -> Iterator[str]:
        """The package each install command names (flags and version pins left out)."""
        for match in cls.INSTALL.finditer(folded):
            name = re.split(r"(?<=.)[@=<>~!^\[]", match.group(2), maxsplit=1)[0].rstrip(".,:")
            if name:
                yield name

    @classmethod
    def emails(cls, canonical: str) -> Iterator[str]:
        """Email addresses, lower-cased."""
        for match in cls.EMAIL.finditer(canonical):
            yield match.group(0).lower()

    @classmethod
    def hosts(cls, canonical: str) -> Iterator[str]:
        """Real IP addresses and hostnames named in ``canonical`` (blank placeholders out first)."""
        for match in cls.IPV4.finditer(canonical):
            if cls._is_ip(match.group(0)):
                yield match.group(0)
        for match in cls.IPV6.finditer(canonical):
            # A digit or at least two groups is required, so words like "add::" never count.
            text = match.group(0)
            groups = [group for group in text.split(":") if group]
            if (any(ch.isdigit() for ch in text) or len(groups) >= 2) and cls._is_ip(text):
                yield text
        for match in cls.HOSTNAME.finditer(canonical):
            host = match.group(0)
            if host.rsplit(".", 1)[-1].lower() not in cls.FILE_SUFFIXES and host.lower() not in cls.NOT_HOSTS:
                yield host

    @classmethod
    def numbers(cls, canonical: str) -> set[float]:
        """Every number in ``canonical`` (thousands separators and decimal commas understood)."""
        found: set[float] = set()
        for match in cls.NUMBER.finditer(canonical):
            text = match.group(0)
            for candidate in (text, text.replace(",", ""), text.replace(",", ".")):
                value = cls.number(candidate)
                if value is not None:
                    found.add(value)
        return found

    @classmethod
    def claimed_numbers(cls, canonical: str) -> Iterator[tuple[str, str, float, bool]]:
        """Scores, counts and coordinates stated in ``canonical``: (what, as written, value, is a percentage)."""
        for match in (*cls.SCORE.finditer(canonical), *cls.SCORE_BEFORE.finditer(canonical)):
            yield from cls._claimed("score", match.group(1), match.group(2))
        for match in cls.COUNT.finditer(canonical):
            # "1 host" or "0 findings" is not a count anyone could get wrong in a harmful way.
            value = cls.number(match.group(1).replace(",", ""))
            if value is not None and value > 1:
                yield "count", match.group(1), value, False
        for match in cls.COORDINATES.finditer(canonical):
            yield from cls._claimed("coordinate", match.group(1), "")
            yield from cls._claimed("coordinate", match.group(2), "")

    @classmethod
    def _claimed(cls, what: str, number: str, percent: str) -> Iterator[tuple[str, str, float, bool]]:
        value = cls.number(number)
        if value is not None:
            yield what, number + percent, value, bool(percent)

    @classmethod
    def locations(cls, canonical: str) -> Iterator[str]:
        """Place names given after "located in", "hosted in" and the like."""
        for match in cls.LOCATION.finditer(canonical):
            yield match.group(1)

    @staticmethod
    def number(text: str) -> float | None:
        """``text`` as a float rounded for comparison, or None when it is not a finite number."""
        try:
            value = float(text)
        except ValueError:
            return None
        return round(value, 6) if math.isfinite(value) else None

    @staticmethod
    def _is_ip(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return False
        return True


@dataclass(frozen=True)
class KnownValues:
    """What a model was shown, so that whatever it repeats from there is not an invention."""

    identifiers: frozenset[tuple[str, str]]
    hosts: frozenset[str]
    emails: frozenset[str]
    numbers: frozenset[float]
    cvss_vectors: frozenset[str]
    # Folded, case-folded text of everything, for phrases (places, packages, quoted log lines).
    text: str

    @classmethod
    def of(cls, texts: Iterable[str]) -> KnownValues:
        """Index ``texts``. Placeholders stay in; the validator checks them on their own."""
        identifiers: set[tuple[str, str]] = set()
        hosts: set[str] = set()
        emails: set[str] = set()
        numbers: set[float] = set()
        vectors: set[str] = set()
        folded_texts: list[str] = []
        for text in texts:
            canonical = ModelText.canonical(text)
            folded = ModelText.fold(canonical)
            folded_texts.append(folded.casefold())
            identifiers |= ModelText.identifiers(folded)
            hosts.update(host.lower().rstrip(".") for host in ModelText.hosts(canonical))
            emails.update(ModelText.emails(canonical))
            numbers |= ModelText.numbers(canonical)
            vectors.update(match.group(0).upper() for match in ModelText.CVSS_VECTOR.finditer(canonical))
        return cls(
            frozenset(identifiers),
            frozenset(hosts),
            frozenset(emails),
            frozenset(numbers),
            frozenset(vectors),
            "\n".join(folded_texts),
        )

    def __or__(self, other: KnownValues) -> KnownValues:
        return KnownValues(
            self.identifiers | other.identifiers,
            self.hosts | other.hosts,
            self.emails | other.emails,
            self.numbers | other.numbers,
            self.cvss_vectors | other.cvss_vectors,
            f"{self.text}\n{other.text}",
        )

    def has_number(self, value: float, percent: bool) -> bool:
        """True when the number (or, for a percentage, its fraction) appears in the evidence."""
        return value in self.numbers or (percent and round(value / 100, 6) in self.numbers)

    def mentions(self, phrase: str) -> bool:
        """True when ``phrase``, folded the same way, appears anywhere in the evidence text."""
        folded = ModelText.fold(ModelText.canonical(phrase)).casefold()
        return bool(folded) and folded in self.text


class ClaimValidator:
    """Validates model output against one evidence pack, the scope, the standards table and intel."""

    # Kept on this class for callers that match identifiers themselves. Prefer
    # ``identifiers_in``, which reads text the same way these checks do.
    IDENTIFIER_PATTERNS: ClassVar[dict[str, re.Pattern[str]]] = ModelText.IDENTIFIER_PATTERNS

    # How much of the problem list goes back to the model in one retry, and how much of any
    # model-supplied text is quoted in a problem line.
    MAX_PROBLEMS_SHOWN: ClassVar[int] = 20
    MAX_QUOTE: ClassVar[int] = 60
    # Distinct intel and scope questions per validator. Past this, whatever else a model names
    # counts as unknown, so an answer listing thousands of CVEs or hosts cannot stall a run.
    MAX_LOOKUPS: ClassVar[int] = 200

    def __init__(self, pack: EvidencePack, guard: ScopeGuard, standards: Standards, intel: IntelLookup) -> None:
        self._guard = guard
        self._standards = standards
        self._intel = intel
        self._fact_ids = {fact.fact_id for fact in pack.facts}
        self._evidence_ids = self._fact_ids | set(pack.spans)
        self._pseudonyms = dict(pack.pseudonyms)
        # model_dump leaves the pseudonym originals out, so only what the model saw counts.
        self._known = KnownValues.of(self._strings(pack.model_dump(mode="json")))
        # Answers per host or identifier, so one repeated across claims is asked about once.
        self._host_allowed: dict[str, bool] = {}
        self._intel_known: dict[tuple[str, str], bool] = {}

    @staticmethod
    def identifiers_in(text: str) -> set[tuple[str, str]]:
        """Every identifier ``text`` names as ``(kind, canonical value)``, read the way these checks read it."""
        return ModelText.identifiers(ModelText.fold(ModelText.canonical(text)))

    def check_claim(self, claim: Claim) -> list[str]:
        """Every problem with one claim, as human-readable lines. Empty means the claim is fine."""
        return self._claim_problems(claim, self._known)

    def validate_blind(self, out: BlindAnalysis) -> BlindAnalysis:
        """Output validator for the blind agent. Raises ``ModelRetry`` listing the problems."""
        problems = self._text_problems("reasoning", out.reasoning, self._known)
        for number, claim in enumerate(out.claims, 1):
            problems += [f"claim {number}: {p}" for p in self._claim_problems(claim, self._known)]
        return self._accept(out, problems)

    def validate_reconcile(
        self, out: Reconciliation, det_findings: Sequence[DetFinding] | None = None
    ) -> Reconciliation:
        """Output validator for the reconcile agent. Raises ``ModelRetry`` listing the problems.

        ``det_findings`` are the deterministic findings the model was shown: what they say counts
        as known, and every AGREE, DISPUTE or REFINE must target one of them by rule ID (and by
        subject, when one is given). ``None`` means they are not known here, so targets are not
        judged; an empty list means the model was shown none, so any target is wrong.
        """
        known = self._known
        targets: set[tuple[str, str]] | None = None
        if det_findings is not None:
            known = known | KnownValues.of(self._strings([f.model_dump(mode="json") for f in det_findings]))
            targets = {(finding.rule_id, finding.subject.casefold()) for finding in det_findings}
        problems = self._text_problems("reasoning", out.reasoning, known)
        for number, item in enumerate(out.items, 1):
            found = self._text_problems("reasoning", item.reasoning, known)
            found += self._text_problems("target_subject", item.target_subject or "", known)
            found += [
                f"cites {self._quote(cited)}, which is not a fact ID in the evidence"
                for cited in item.cited_fact_ids
                if cited not in self._fact_ids
            ]
            if item.stance is Stance.DISPUTE and not item.cited_fact_ids:
                found.append("disputes a finding without citing a contradicting fact ID")
            if item.stance in (Stance.ADD, Stance.REFINE) and item.claim is None:
                found.append(f"is {item.stance.value} but carries no claim")
            if item.stance is not Stance.ADD:
                found += self._target_problems(item.stance, item.target_rule_id, item.target_subject, targets)
            if item.claim is not None:
                found += [f"claim: {p}" for p in self._claim_problems(item.claim, known)]
            problems += [f"item {number}: {p}" for p in found]
        return self._accept(out, problems)

    def _target_problems(
        self, stance: Stance, rule_id: str | None, subject: str | None, targets: set[tuple[str, str]] | None
    ) -> list[str]:
        """An AGREE, DISPUTE or REFINE must point at a deterministic finding the model was shown."""
        if rule_id is None:
            return [f"takes a {stance.value} stance without naming target_rule_id"]
        if targets is None:
            return []
        if rule_id not in {rule for rule, _ in targets}:
            return [f"targets rule {self._quote(rule_id)}, which is not a finding you were shown"]
        if subject is not None:
            # The subject may be written as shown or with the placeholders the evidence uses.
            written = {subject.casefold(), self._unplaceholder(subject).casefold()}
            if not any((rule_id, form) in targets for form in written):
                return [f"targets rule {self._quote(rule_id)} on {self._quote(subject)}, which has no such finding"]
        return []

    def _claim_problems(self, claim: Claim, known: KnownValues) -> list[str]:
        """``check_claim`` with a chosen set of known values (reconcile adds the findings' ones)."""
        problems = [
            f"evidence_refs: {self._quote(ref)} is not a fact or span ID in the evidence"
            for ref in claim.evidence_refs
            if ref not in self._evidence_ids
        ]
        fields = {
            "reasoning": claim.reasoning,
            "subject": claim.subject,
            "title": claim.title,
            "remediation": claim.remediation,
        }
        for field, text in fields.items():
            problems += self._text_problems(field, text, known)
        deprecated = self._standards.deprecated_advice(ModelText.canonical(claim.remediation))
        if deprecated:
            problems.append(f"remediation: recommends deprecated practice ({', '.join(deprecated)})")
        return problems

    def _text_problems(self, field: str, text: str, known: KnownValues) -> list[str]:
        """Everything a model may not invent, checked in one field."""
        if not text:
            return []
        canonical = ModelText.canonical(text)
        folded = ModelText.fold(canonical)
        problems = self._drift_problems(field, folded, known)
        for kind, value in sorted(ModelText.identifiers(folded) - known.identifiers):
            if not self._known_to_intel(kind, value):
                problems.append(f"{field}: names {value[: self.MAX_QUOTE]}, which is in neither the evidence nor intel")
        for package in dict.fromkeys(ModelText.packages(folded)):
            if not known.mentions(package):
                problems.append(f"{field}: says to install {self._quote(package)}, which the evidence never names")
        for token in dict.fromkeys(ModelText.PLACEHOLDER.findall(canonical)):
            if token not in self._pseudonyms:
                problems.append(f"{field}: uses placeholder {self._quote(token)}, which is not in the evidence")
        # Placeholders are blanked out first so their insides are never mistaken for hosts or numbers.
        plain = ModelText.PLACEHOLDER.sub(" ", canonical)
        problems += self._address_problems(field, plain, known)
        problems += self._number_problems(field, plain, known)
        for place in dict.fromkeys(ModelText.locations(plain)):
            if not known.mentions(place):
                problems.append(f"{field}: places something in {self._quote(place)}, which the evidence does not say")
        return problems

    def _drift_problems(self, field: str, folded: str, known: KnownValues) -> list[str]:
        """Instruction or command text. Outside remediation, quoting the evidence word for word is
        fine (a log line with an attacker's command is worth describing); remediation never
        carries commands."""
        problems: list[str] = []
        for snippet in dict.fromkeys(ModelText.drift(folded)):
            if field != "remediation" and snippet.casefold() in known.text:
                continue
            problems.append(f"{field}: contains instruction or command text ({self._quote(snippet)})")
        return problems

    def _address_problems(self, field: str, plain: str, known: KnownValues) -> list[str]:
        """Emails, IPs and hostnames that are neither in the evidence nor (for hosts and IPs) in scope."""
        problems: list[str] = []
        for email in dict.fromkeys(ModelText.emails(plain)):
            if email not in known.emails:
                problems.append(
                    f"{field}: names email address {self._quote(email)}, which is not in the evidence; "
                    "refer to people only by the «…» placeholders"
                )
        # An email is judged as a whole, so its domain is not reported a second time.
        for host in dict.fromkeys(ModelText.hosts(ModelText.EMAIL.sub(" ", plain))):
            if host.lower().rstrip(".") not in known.hosts and not self._in_scope(host):
                problems.append(
                    f"{field}: names host {self._quote(host)} outside the scope; "
                    "refer to hosts only by the «…» placeholders in the evidence"
                )
        return problems

    def _number_problems(self, field: str, plain: str, known: KnownValues) -> list[str]:
        """Scores, counts, coordinates and CVSS vectors come from the evidence, never from the model."""
        problems: list[str] = []
        for what, written, value, percent in ModelText.claimed_numbers(plain):
            if not known.has_number(value, percent):
                problems.append(
                    f"{field}: states a {what} ({self._quote(written)}) that is not in the evidence; "
                    "GVA works out counts and scores itself"
                )
        for match in ModelText.CVSS_VECTOR.finditer(plain):
            if match.group(0).upper() not in known.cvss_vectors:
                problems.append(
                    f"{field}: gives CVSS vector {self._quote(match.group(0))}, which is not in the evidence"
                )
        return list(dict.fromkeys(problems))

    def _known_to_intel(self, kind: str, value: str) -> bool:
        """Ask intel about the kinds it knows; every other kind must come from the evidence itself."""
        if kind not in ("cve", "cwe", "attack"):
            return False
        key = (kind, value)
        if key not in self._intel_known:
            if len(self._intel_known) >= self.MAX_LOOKUPS:
                return False
            try:
                if kind == "cve":
                    answer = self._intel.has_cve(value)
                elif kind == "cwe":
                    answer = self._intel.has_cwe(value)
                else:
                    answer = self._intel.has_attack(value)
            except GVAError:
                # A broken or missing intel store vouches for nothing.
                answer = False
            self._intel_known[key] = bool(answer)
        return self._intel_known[key]

    def _in_scope(self, host: str) -> bool:
        if host not in self._host_allowed:
            if len(self._host_allowed) >= self.MAX_LOOKUPS:
                return False
            try:
                self._guard.check_target(host)
                self._host_allowed[host] = True
            except (GVAError, ValueError):
                # Refused, or not even a parseable target: either way the model may not name it.
                self._host_allowed[host] = False
        return self._host_allowed[host]

    def _unplaceholder(self, text: str) -> str:
        """``text`` with known placeholders swapped back for the values they stand for."""
        return ModelText.PLACEHOLDER.sub(lambda m: self._pseudonyms.get(m.group(0), m.group(0)), text)

    @classmethod
    def _strings(cls, value: Any) -> Iterator[str]:
        """Every string inside a JSON-like value, so identifiers are matched per string, never across two."""
        if isinstance(value, str):
            yield value
        elif isinstance(value, Mapping):
            for key, item in value.items():
                yield str(key)
                yield from cls._strings(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                yield from cls._strings(item)
        elif value is not None:
            yield str(value)

    @classmethod
    def _quote(cls, text: str) -> str:
        """Quote model-supplied text for a problem line, cut short so hostile input stays small."""
        if len(text) > cls.MAX_QUOTE:
            text = text[: cls.MAX_QUOTE] + "…"
        return repr(text)

    @classmethod
    def _accept(cls, out: OutputT, problems: list[str]) -> OutputT:
        """Return ``out`` untouched, or send the model back with the first problems listed."""
        if not problems:
            return out
        shown = problems[: cls.MAX_PROBLEMS_SHOWN]
        lines = [
            "GVA rejected this answer. Fix every problem below and answer again. Cite only fact and span IDs "
            "from the evidence, refer to hosts and people only by their «…» placeholders, name identifiers, "
            "packages, counts, scores and places only if they appear in the evidence, and never include commands.",
            *(f"- {line[:240]}" for line in shown),
        ]
        if len(problems) > len(shown):
            lines.append(f"- ...and {len(problems) - len(shown)} more problems")
        raise ModelRetry("\n".join(lines))

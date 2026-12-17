"""Parsers that turn configuration text into the vendor-neutral model."""

from __future__ import annotations

import ipaddress
import re
import shlex
from abc import ABC, abstractmethod
from typing import Any

from gva.tools.config_audit.model import MAX_RULE_TEXT, FirewallPolicy, FwRule
from gva.tools.config_audit.spaces import UNIVERSE, Box, IntervalSet

MAX_LINE = 64 * 1024
V4_BASE = 0xFFFF00000000

PROTOCOLS = {
    "icmp": 1, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ah": 51,
    "icmpv6": 58, "ipv6-icmp": 58, "sctp": 132, "udplite": 136,
}  # fmt: skip
SERVICES = {
    "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "dns": 53, "http": 80, "www": 80, "ntp": 123,
    "https": 443, "imap": 143, "imaps": 993, "pop3": 110, "pop3s": 995, "ftp": 21, "snmp": 161,
    "ldap": 389, "ldaps": 636, "mysql": 3306, "postgresql": 5432, "bootps": 67, "bootpc": 68,
}  # fmt: skip


class FieldCodec:
    """Turns textual match values (addresses, ports, protocols, states) into interval sets.

    Interface and state names are interned to integers, one table per dimension, so the
    algebra only ever sees numbers. One codec is used per parsed file.
    """

    def __init__(self) -> None:
        self._names: dict[str, dict[str, int]] = {"iif": {}, "oif": {}, "state": {}}

    def ip_set(self, text: str) -> IntervalSet:
        ranges: list[tuple[int, int]] = []
        for part in text.split(","):
            part = part.strip()
            if not part:
                raise ValueError("empty address")
            if "-" in part and "/" not in part:
                lo_text, hi_text = part.split("-", 1)
                lo, hi = ipaddress.ip_address(lo_text), ipaddress.ip_address(hi_text)
                if lo.version != hi.version or int(lo) > int(hi):
                    raise ValueError(f"bad address range {part!r}")
                base = V4_BASE if lo.version == 4 else 0
                ranges.append((base + int(lo), base + int(hi)))
                continue
            net = ipaddress.ip_network(part, strict=False)
            if net.prefixlen == 0:
                return IntervalSet.full(UNIVERSE["src"])
            base = V4_BASE if net.version == 4 else 0
            ranges.append((base + int(net.network_address), base + int(net.broadcast_address)))
        return IntervalSet.of(*ranges)

    def port_set(self, text: str) -> IntervalSet:
        ranges: list[tuple[int, int]] = []
        for part in text.strip("{} ").split(","):
            part = part.strip()
            if not part:
                continue
            sep = ":" if ":" in part else "-" if "-" in part else None
            if sep:
                lo_text, hi_text = part.split(sep, 1)
                lo = self._port(lo_text) if lo_text else 0
                hi = self._port(hi_text) if hi_text else 65535
            else:
                lo = hi = self._port(part)
            if lo > hi:
                raise ValueError(f"reversed port range {part!r}")
            ranges.append((lo, hi))
        if not ranges:
            raise ValueError("empty port list")
        return IntervalSet.of(*ranges)

    @staticmethod
    def _port(text: str) -> int:
        text = text.strip().lower()
        value = int(text) if text.isdigit() else SERVICES[text]
        if not 0 <= value <= 65535:
            raise ValueError(f"port out of range: {value}")
        return value

    @staticmethod
    def proto_set(text: str) -> IntervalSet:
        text = text.strip().lower()
        if text in ("all", "any", "0"):
            return IntervalSet.full(UNIVERSE["proto"])
        value = int(text) if text.isdigit() else PROTOCOLS[text]
        if not 0 <= value <= 255:
            raise ValueError(f"protocol out of range: {value}")
        return IntervalSet.of((value, value))

    def named_set(self, dim: str, text: str) -> IntervalSet:
        """Interface or connection-state names; a trailing ``+`` or ``*`` wildcard is not modelled."""
        table = self._names[dim]
        ids = []
        for name in (n.strip().upper() if dim == "state" else n.strip() for n in text.split(",")):
            if not name or name.endswith(("+", "*")):
                raise ValueError(f"unsupported name {name!r}")
            ids.append(table.setdefault(name, len(table) + 1))
        return IntervalSet.of(*((i, i) for i in ids))

    @staticmethod
    def negate(dim: str, values: IntervalSet) -> IntervalSet:
        return values.complement(UNIVERSE[dim])


class ConfigParser(ABC):
    """A parser for one configuration format."""

    @abstractmethod
    def parse(self, text: str) -> Any:
        """Parse ``text``. Bad lines become warnings; the parser itself never raises on content."""


class RuleParser(ConfigParser):
    """Shared plumbing for firewall parsers: rule numbering and warnings."""

    # One codec per parsed file, so interface and state ids mean the same thing in every rule.
    _codec: FieldCodec

    def parse(self, text: str) -> FirewallPolicy:
        raise NotImplementedError

    @staticmethod
    def _make_rule(
        policy: FirewallPolicy, table: str, chain: str, action: str, dims: dict[str, IntervalSet],
        opaque: bool, line_no: int, text: str,
    ) -> None:  # fmt: skip
        target = policy.chain(table, chain)
        target.rules.append(
            FwRule(
                index=policy.rule_count,
                table=target.table,
                chain=target.name,
                position=len(target.rules) + 1,
                action=action,
                box=Box.with_dims(**dims),
                opaque=opaque,
                line_no=line_no,
                text=text[:MAX_RULE_TEXT],
            )
        )


class IptablesParser(RuleParser):
    """Reads ``iptables-save`` / ``ip6tables-save`` output."""

    # Modules whose options are fully modelled; anything else makes the rule opaque.
    KNOWN_MODULES = frozenset({"tcp", "udp", "multiport", "state", "conntrack", "comment"})
    TERMINAL = {"ACCEPT": "accept", "DROP": "drop", "REJECT": "reject"}
    OPTION_DIMS = {
        "-s": "src", "--source": "src", "--src": "src",
        "-d": "dst", "--destination": "dst", "--dst": "dst",
        "-p": "proto", "--protocol": "proto",
        "-i": "iif", "--in-interface": "iif",
        "-o": "oif", "--out-interface": "oif",
        "--sport": "sport", "--source-port": "sport", "--sports": "sport", "--source-ports": "sport",
        "--dport": "dport", "--destination-port": "dport", "--dports": "dport", "--destination-ports": "dport",
        "--state": "state", "--ctstate": "state",
    }  # fmt: skip

    def parse(self, text: str) -> FirewallPolicy:
        self._codec = FieldCodec()
        policy = FirewallPolicy(source="iptables")
        table = "filter"
        for line_no, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip().replace("\x00", "")
            if not line or line.startswith("#") or line == "COMMIT":
                continue
            if len(line) > MAX_LINE:
                policy.warnings.append(f"line {line_no}: skipped, longer than {MAX_LINE} bytes")
                continue
            if line.startswith("*"):
                table = line[1:].strip() or "filter"
            elif line.startswith(":"):
                parts = line[1:].split()
                if len(parts) >= 2 and parts[1] != "-":
                    policy.chain(table, parts[0]).policy = parts[1].lower()
                elif parts:
                    policy.chain(table, parts[0])
            elif line.startswith(("-A ", "--append ")):
                self._parse_rule(policy, table, line, line_no)
            else:
                policy.warnings.append(f"line {line_no}: not understood")
        return policy

    def _parse_rule(self, policy: FirewallPolicy, table: str, line: str, line_no: int) -> None:
        try:
            tokens = shlex.split(line)
        except ValueError:
            policy.warnings.append(f"line {line_no}: unbalanced quotes")
            return
        chain = tokens[1] if len(tokens) > 1 else ""
        if not chain:
            policy.warnings.append(f"line {line_no}: rule without a chain")
            return
        codec = self._codec
        dims: dict[str, IntervalSet] = {}
        opaque = False
        action = "none"
        negate = False
        after_target = False
        i = 2
        while i < len(tokens):
            tok = tokens[i]
            i += 1
            if tok == "!":
                negate = True
                continue
            if tok in ("-j", "--jump", "-g", "--goto"):
                target = tokens[i] if i < len(tokens) else ""
                i += 1
                action = self.TERMINAL.get(target, "return" if target == "RETURN" else "jump")
                if target == "LOG":
                    action = "log"
                after_target = True
                continue
            if after_target and tok.startswith("--") and tok not in self.OPTION_DIMS:
                # Options after the target belong to it (--reject-with, --log-prefix, --to-destination)
                # and change what happens to a packet, not which packets match. Skip their values.
                while i < len(tokens) and not tokens[i].startswith("-"):
                    i += 1
                continue
            if tok in ("-m", "--match"):
                module = tokens[i] if i < len(tokens) else ""
                i += 1
                opaque = opaque or module not in self.KNOWN_MODULES
                continue
            if tok == "--comment":
                i += 1
                continue
            dim = self.OPTION_DIMS.get(tok)
            if dim is None:
                # An option we do not model: skip its values and mark the rule opaque.
                opaque = opaque or tok not in ("-c", "--set-counters")
                while i < len(tokens) and not tokens[i].startswith("-"):
                    i += 1
                negate = False
                continue
            if i < len(tokens) and tokens[i] == "!":
                negate = True
                i += 1
            value = tokens[i] if i < len(tokens) else ""
            i += 1
            try:
                values = self._decode(codec, dim, value)
                if negate:
                    values = codec.negate(dim, values)
                dims[dim] = dims[dim].intersect(values) if dim in dims else values
            except (ValueError, KeyError):
                policy.warnings.append(f"line {line_no}: cannot model {tok} {value!r}; rule treated as opaque")
                opaque = True
            negate = False
        self._make_rule(policy, table, chain, action, dims, opaque, line_no, line)

    @staticmethod
    def _decode(codec: FieldCodec, dim: str, value: str) -> IntervalSet:
        if dim in ("src", "dst"):
            result = codec.ip_set(value)
            return result
        if dim == "proto":
            return codec.proto_set(value)
        if dim in ("sport", "dport"):
            return codec.port_set(value)
        return codec.named_set(dim, value)


class NftablesParser(RuleParser):
    """Reads ``nft list ruleset`` output (and hand-written nftables files)."""

    TOKEN = re.compile(r'"[^"]*"|\n|[{};]|[^\s{};"]+')
    VERDICTS = {"accept": "accept", "drop": "drop", "reject": "reject", "return": "return"}
    OPERATORS = frozenset({"==", "!=", "eq", "ne"})
    L4 = frozenset({"tcp", "udp", "sctp", "udplite"})

    def parse(self, text: str) -> FirewallPolicy:
        self._codec = FieldCodec()
        policy = FirewallPolicy(source="nftables")
        tokens: list[tuple[str, int]] = []
        for line_no, raw in enumerate(text.replace("\x00", "").splitlines(), start=1):
            if len(raw) > MAX_LINE:
                policy.warnings.append(f"line {line_no}: skipped, longer than {MAX_LINE} bytes")
                continue
            body = re.sub(r'^((?:[^"#]|"[^"]*")*)#.*$', r"\1", raw)
            tokens.extend((t, line_no) for t in self.TOKEN.findall(body))
            tokens.append(("\n", line_no))
        pos = 0
        while pos < len(tokens):
            word = tokens[pos][0]
            if word == "table" and pos + 3 < len(tokens) and tokens[pos + 3][0] == "{":
                pos = self._table(policy, tokens, pos)
            else:
                pos += 1
        return policy

    def _table(self, policy: FirewallPolicy, tokens: list[tuple[str, int]], pos: int) -> int:
        name = f"{tokens[pos + 1][0]}-{tokens[pos + 2][0]}"
        pos += 4
        while pos < len(tokens) and tokens[pos][0] != "}":
            if tokens[pos][0] == "chain" and pos + 2 < len(tokens) and tokens[pos + 2][0] == "{":
                pos = self._chain(policy, name, tokens, pos)
            elif tokens[pos][0] == "{":
                pos = self._skip_block(tokens, pos)
            else:
                pos += 1
        if pos >= len(tokens):
            policy.warnings.append(f"table {name}: missing closing brace")
        return pos + 1

    @staticmethod
    def _skip_block(tokens: list[tuple[str, int]], pos: int) -> int:
        depth = 0
        while pos < len(tokens):
            depth += {"{": 1, "}": -1}.get(tokens[pos][0], 0)
            pos += 1
            if depth == 0:
                break
        return pos

    def _chain(self, policy: FirewallPolicy, table: str, tokens: list[tuple[str, int]], pos: int) -> int:
        chain = policy.chain(table, tokens[pos + 1][0])
        base = False
        pos += 3
        while pos < len(tokens) and tokens[pos][0] != "}":
            if tokens[pos][0] in ("\n", ";"):
                pos += 1
                continue
            statement: list[tuple[str, int]] = []
            depth = 0
            while pos < len(tokens):
                word = tokens[pos][0]
                if depth == 0 and (word in ("\n", ";") or word == "}"):
                    break
                depth += {"{": 1, "}": -1}.get(word, 0)
                if word != "\n":
                    statement.append(tokens[pos])
                pos += 1
            words = [w for w, _ in statement]
            if words[0] == "type":
                base = True
            elif words[0] == "policy" and len(words) > 1:
                chain.policy = words[1].lower()
            else:
                self._rule(policy, table, chain.name, statement)
        if base and chain.policy is None:
            chain.policy = "accept"
        if pos >= len(tokens):
            policy.warnings.append(f"chain {chain.name}: missing closing brace")
        return pos + 1

    def _rule(self, policy: FirewallPolicy, table: str, chain: str, statement: list[tuple[str, int]]) -> None:
        words = [w for w, _ in statement]
        codec = self._codec
        dims: dict[str, IntervalSet] = {}
        opaque = False
        action = "none"
        i = 0

        def value() -> str:
            """Read one value: an operator-prefixed word or a braced set joined into a list."""
            nonlocal i
            negate = False
            while i < len(words) and words[i] in self.OPERATORS:
                negate = negate or words[i] in ("!=", "ne")
                i += 1
            if i < len(words) and words[i] == "{":
                depth, parts = 0, []
                while i < len(words):
                    depth += {"{": 1, "}": -1}.get(words[i], 0)
                    if words[i] not in ("{", "}"):
                        parts.append(words[i])
                    i += 1
                    if depth == 0:
                        break
                text = "".join(parts)
            else:
                text = words[i].strip('"') if i < len(words) else ""
                i += 1
            return ("!" if negate else "") + text

        def constrain(dim: str, raw: str, decode: Any) -> None:
            nonlocal opaque
            negate = raw.startswith("!")
            try:
                values = decode(raw.lstrip("!"))
                if negate:
                    values = codec.negate(dim, values)
                dims[dim] = dims[dim].intersect(values) if dim in dims else values
            except (ValueError, KeyError):
                policy.warnings.append(f"line {statement[0][1]}: cannot model {dim} {raw!r}; rule treated as opaque")
                opaque = True

        while i < len(words):
            word = words[i]
            i += 1
            nxt = words[i] if i < len(words) else ""
            if word in ("ip", "ip6") and nxt in ("saddr", "daddr"):
                i += 1
                constrain("src" if nxt == "saddr" else "dst", value(), codec.ip_set)
            elif word in ("ip", "ip6") and nxt in ("protocol", "nexthdr"):
                i += 1
                constrain("proto", value(), codec.proto_set)
            elif word == "meta" and nxt == "l4proto":
                i += 1
                constrain("proto", value(), codec.proto_set)
            elif word in self.L4 and nxt in ("dport", "sport"):
                i += 1
                constrain("proto", word, codec.proto_set)
                constrain("dport" if nxt == "dport" else "sport", value(), codec.port_set)
            elif word in ("iif", "iifname", "oif", "oifname"):
                dim = "iif" if word.startswith("ii") else "oif"
                constrain(dim, value(), lambda v, d=dim: codec.named_set(d, v))
            elif word == "ct" and nxt == "state":
                i += 1
                constrain("state", value(), lambda v: codec.named_set("state", v))
            elif word in self.VERDICTS:
                action = self.VERDICTS[word]
                if action == "reject":
                    i = len(words)  # everything after reject is its "with ..." modifier
            elif word in ("jump", "goto"):
                action = "jump"
                i += 1
            elif word == "counter":
                while i + 1 < len(words) and words[i] in ("packets", "bytes"):
                    i += 2
            elif word == "log":
                action = action if action != "none" else "log"
                while i + 1 < len(words) and words[i] in ("prefix", "level", "group", "snaplen", "queue-threshold"):
                    i += 2
            elif word == "comment":
                i += 1
            else:
                opaque = True
        self._make_rule(policy, table, chain, action, dims, opaque, statement[0][1], " ".join(words))


def detect_format(text: str) -> str:
    """Guess the format from content: ``iptables``, ``nftables``, ``sshd`` or ``unknown``."""
    head = text[:200_000]
    if re.search(r"^\*(filter|nat|mangle|raw|security)\b", head, re.M) or re.search(r"^:[A-Z]+ \S+ \[", head, re.M):
        return "iptables"
    if re.search(r"^\s*(table\s+(inet|ip6?|arp|bridge|netdev)\s+\S+\s*\{|flush ruleset)", head, re.M):
        return "nftables"
    if re.search(
        r"^\s*(PermitRootLogin|PasswordAuthentication|Port|Protocol|HostKey|UsePAM|Subsystem|Match"
        r"|AuthorizedKeysFile)\s",
        head, re.M | re.I,
    ):  # fmt: skip
        return "sshd"
    return "unknown"

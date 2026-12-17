"""Runs the nmap binary and hands back its XML. Never uses a shell."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import shutil
from collections.abc import Sequence

from gva.errors import ConfigError, GVAError, ToolUnavailable
from gva.tools.nmap.models import NmapInputs
from gva.tools.nmap.ports import PortPlan
from gva.tools.nmap.profiles import NmapProfile

MAX_OUTPUT = 32 * 1024 * 1024


class NmapRunner:
    """Builds the argument list and runs nmap with XML output on stdout."""

    def __init__(self, binary: str = "nmap") -> None:
        self.binary = binary

    @staticmethod
    def needs_sudo(profile: NmapProfile) -> bool:
        """True when the profile needs raw sockets and we are not already root."""
        geteuid = getattr(os, "geteuid", None)
        return profile.needs_root and not (geteuid is not None and geteuid() == 0)

    @staticmethod
    def family(targets: Sequence[str]) -> int:
        """4 or 6: the address family of the targets. nmap scans one family per run, so mixing is refused."""
        try:
            families = {ipaddress.ip_network(t, strict=False).version for t in targets}
        except ValueError as exc:
            raise GVAError(f"nmap targets must be addresses or networks: {exc}") from None
        if len(families) != 1:
            raise GVAError("nmap scans IPv4 and IPv6 targets in separate runs; got both in one")
        return families.pop()

    def build_args(
        self,
        inputs: NmapInputs,
        targets: list[str],
        *,
        use_sudo: bool = False,
        scan_args: Sequence[str] | None = None,
    ) -> list[str]:
        """Profile arguments, ``-6`` for IPv6, XML to stdout, then ``--`` and the already-validated targets.

        ``scan_args`` are the profile arguments after ``PortPlan`` fitted them to the scope. Without
        them the profile is used as is, with a ``ports`` override replacing its own port selection.
        """
        if scan_args is None:
            scan_args = PortPlan(lambda _port: None).scan_args(NmapProfile.get(inputs.profile), inputs.ports)
        args = list(scan_args)
        if self.family(targets) == 6:
            args.append("-6")
        command = [self.binary, *args, "-oX", "-", "--", *targets]
        return ["sudo", "-n", *command] if use_sudo else command

    async def run(
        self,
        inputs: NmapInputs,
        targets: list[str],
        *,
        use_sudo: bool = False,
        scan_args: Sequence[str] | None = None,
    ) -> str:
        """Run the scan and return its XML.

        Raises ``ToolUnavailable`` when nmap is missing, ``ConfigError`` when a root profile needs
        sudo and sudo is missing, and ``GVAError`` when the scan fails or times out.
        """
        if not targets:
            raise GVAError("nmap has no targets to scan")
        if shutil.which(self.binary) is None:
            raise ToolUnavailable("the nmap binary is not installed or not on PATH")
        command = self.build_args(inputs, targets, use_sudo=use_sudo, scan_args=scan_args)
        try:
            process = await asyncio.create_subprocess_exec(
                *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
        except FileNotFoundError:
            if use_sudo:
                raise ConfigError(
                    "this nmap profile needs root and sudo is not installed; run GVA as root or give nmap "
                    "the NET_RAW capability"
                ) from None
            raise ToolUnavailable(f"could not start {self.binary}: it is not installed or not on PATH") from None
        except PermissionError:
            raise ConfigError(f"{command[0]} is not executable by this user") from None
        try:
            out, err = await asyncio.wait_for(process.communicate(), timeout=inputs.timeout_s)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise GVAError(f"nmap timed out after {inputs.timeout_s}s") from None
        xml = out[:MAX_OUTPUT].decode("utf-8", errors="replace")
        if process.returncode != 0 and "<nmaprun" not in xml:
            tail = err.decode("utf-8", errors="replace").strip()[-500:]
            hint = " (root profiles need root, sudo without a password, or the NET_RAW capability)" if use_sudo else ""
            raise GVAError(f"nmap exited with {process.returncode}: {tail}{hint}")
        return xml

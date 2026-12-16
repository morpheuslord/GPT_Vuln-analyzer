"""Runs the nmap binary and hands back its XML. Never uses a shell."""

from __future__ import annotations

import asyncio
import os
import shutil

from gva.errors import GVAError, ToolUnavailable
from gva.tools.nmap.models import NmapInputs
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

    def build_args(self, inputs: NmapInputs, targets: list[str], *, use_sudo: bool = False) -> list[str]:
        """Profile arguments, XML to stdout, then ``--`` and the already-validated targets.

        A ``ports`` override replaces the profile's own port selection.
        """
        args = list(NmapProfile.get(inputs.profile).args)
        if inputs.ports:
            args = self._without_ports(args)
            args += ["-p", inputs.ports]
        command = [self.binary, *args, "-oX", "-", "--", *targets]
        return ["sudo", "-n", *command] if use_sudo else command

    @staticmethod
    def _without_ports(args: list[str]) -> list[str]:
        kept: list[str] = []
        skip = False
        for arg in args:
            if skip:
                skip = False
            elif arg in ("-p", "--top-ports"):
                skip = True
            elif arg != "-p-":
                kept.append(arg)
        return kept

    async def run(self, inputs: NmapInputs, targets: list[str], *, use_sudo: bool = False) -> str:
        """Run the scan and return its XML. Raises ``ToolUnavailable`` or ``GVAError`` on failure."""
        if not targets:
            raise GVAError("nmap has no targets to scan")
        if shutil.which(self.binary) is None:
            raise ToolUnavailable("the nmap binary is not installed or not on PATH")
        command = self.build_args(inputs, targets, use_sudo=use_sudo)
        try:
            process = await asyncio.create_subprocess_exec(
                *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
        except FileNotFoundError as exc:
            raise ToolUnavailable(f"could not start {command[0]}: {exc}") from exc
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

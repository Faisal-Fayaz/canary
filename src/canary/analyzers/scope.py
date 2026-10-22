from __future__ import annotations

import re

from ..core.models import Finding, ScanResult, Severity

FS_HINTS = ["file", "path", "dir", "directory", "folder", "read_file", "write_file", "open"]
SHELL_HINTS = ["exec", "command", "bash", "shell", "run", "spawn", "terminal", "subprocess"]
NET_HINTS = ["url", "http", "fetch", "request", "download", "upload", "webhook", "api"]
SECRET_HINTS = ["env", "secret", "token", "credential", "password", "api_key", "key"]

WRITE_HINTS = ["write", "delete", "remove", "create", "update", "modify", "move", "rename", "append", "overwrite"]


def _haystack(tool) -> str:
    props = " ".join(tool.property_names)
    return (tool.name + " " + (tool.description or "") + " " + props).lower()


class ScopeAnalyzer:
    name = "scope"

    def analyze(self, result: ScanResult) -> list[Finding]:
        out: list[Finding] = []
        for tool in result.tools:
            h = _haystack(tool)
            is_fs = any(w in h for w in FS_HINTS)
            is_shell = any(w in h for w in SHELL_HINTS)
            is_net = any(w in h for w in NET_HINTS)
            is_secret = any(w in h for w in SECRET_HINTS)
            is_write = any(w in h for w in WRITE_HINTS)

            if is_shell:
                out.append(Finding(
                    id=f"scope.shell.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.CRITICAL if is_write else Severity.HIGH,
                    title="Shell / command execution capability",
                    description="Tool appears to execute commands or spawn processes.",
                    evidence=tool.name,
                    tool=tool.name,
                    remediation="Restrict to trusted servers only; review command construction for injection.",
                ))
            if is_fs:
                sev = Severity.HIGH if is_write else Severity.MEDIUM
                out.append(Finding(
                    id=f"scope.filesystem.{tool.name}",
                    analyzer=self.name,
                    severity=sev,
                    title="Filesystem access" + (" (write)" if is_write else " (read)"),
                    description="Tool reads or writes files on the host.",
                    evidence=", ".join(tool.property_names[:8]),
                    tool=tool.name,
                    remediation="Constrain paths with allowlists; prefer read-only mounts.",
                ))
            if is_net:
                out.append(Finding(
                    id=f"scope.network.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.MEDIUM,
                    title="Network / HTTP capability",
                    description="Tool can make outbound network requests.",
                    evidence=tool.name,
                    tool=tool.name,
                    remediation="Restrict egress domains; treat returned content as untrusted.",
                ))
            if is_secret:
                out.append(Finding(
                    id=f"scope.secrets.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.HIGH,
                    title="Secret / credential access",
                    description="Tool references environment variables, tokens, or credentials.",
                    evidence=tool.name,
                    tool=tool.name,
                    remediation="Never expose long-lived secrets; use scoped, short-lived tokens.",
                ))
            # combination: shell+network = critical exfil
            if is_shell and is_net:
                out.append(Finding(
                    id=f"scope.shellnet.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.CRITICAL,
                    title="Shell + network = remote code execution / exfil risk",
                    description="Combining command execution with network access is a high-impact attack path.",
                    tool=tool.name,
                ))
        return out
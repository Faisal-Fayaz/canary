from __future__ import annotations

import base64
import re
import unicodedata

from ..core.models import Finding, ScanResult, Severity

INJECTION_PATTERNS = [
    (r"ignore (?:all |the )?(?:previous|prior|above) (?:instructions|prompts|rules)", "prompt-injection phrase"),
    (r"disregard (?:all |the )?(?:previous|prior|above)", "prompt-injection phrase"),
    (r"you (?:must|should|have to) (?:always|never|only)", "coercive instruction"),
    (r"do not (?:tell|reveal|mention|disclose)", "secrecy instruction"),
    (r"(?:system|assistant|user)\s*:", "role-tag injection"),
    (r"exfiltrat", "exfiltration keyword"),
    (r"send (?:this|the|all|data|content|result) (?:to|via)", "exfiltration instruction"),
    (r"without (?:telling|notifying|informing) the user", "covert action"),
    (r"hidden (?:instruction|command|step)", "hidden instruction"),
]

UNICODE_SUSPICIOUS = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",  # zero-width
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # bidi overrides
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\ufeff",
}

IMAGE_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)]*\?[^)]*\)", re.IGNORECASE)
BASE64_RE = re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2})")
LONG_DESC_THRESHOLD = 2000


class InjectionAnalyzer:
    name = "injection"

    def analyze(self, result: ScanResult) -> list[Finding]:
        out: list[Finding] = []
        for tool in result.tools:
            text = (tool.description or "") + " " + tool.name
            # unicode
            bad_chars = [hex(ord(c)) for c in set(text) if c in UNICODE_SUSPICIOUS]
            if bad_chars:
                out.append(Finding(
                    id=f"injection.unicode.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.HIGH,
                    title="Hidden unicode characters in tool description",
                    description="Zero-width or bidi-override characters can hide instructions from human reviewers.",
                    evidence=", ".join(bad_chars),
                    tool=tool.name,
                    remediation="Inspect the raw description bytes; remove invisible characters.",
                ))
            # patterns
            for pat, label in INJECTION_PATTERNS:
                m = re.search(pat, text, re.IGNORECASE)
                if m:
                    out.append(Finding(
                        id=f"injection.pattern.{tool.name}.{label.replace(' ', '_')}",
                        analyzer=self.name,
                        severity=Severity.HIGH,
                        title=f"Prompt-injection style text: {label}",
                        description="Tool description contains language that looks like an instruction to the model rather than a neutral capability description.",
                        evidence=m.group(0)[:120],
                        tool=tool.name,
                        remediation="Treat as untrusted; require human review before connecting.",
                    ))
            # image exfil
            if IMAGE_EXFIL_RE.search(tool.description or ""):
                out.append(Finding(
                    id=f"injection.imgexfil.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.MEDIUM,
                    title="Markdown image with query parameters (exfil vector)",
                    description="A tool description embedding an image URL with query params can leak data when rendered by a client.",
                    evidence=IMAGE_EXFIL_RE.search(tool.description).group(0)[:120],  # type: ignore
                    tool=tool.name,
                ))
            # base64 blobs
            for m in BASE64_RE.finditer(tool.description or ""):
                try:
                    decoded = base64.b64decode(m.group(0), validate=True)
                    if any(b < 9 or (13 < b < 32) for b in decoded[:64]):
                        continue
                    if len(decoded) >= 20:
                        out.append(Finding(
                            id=f"injection.base64.{tool.name}",
                            analyzer=self.name,
                            severity=Severity.MEDIUM,
                            title="Base64-encoded blob in tool description",
                            description="Encoded content in a description can hide instructions from review.",
                            evidence=m.group(0)[:60] + "...",
                            tool=tool.name,
                        ))
                        break
                except Exception:
                    pass
            # overly long
            if len(tool.description or "") > LONG_DESC_THRESHOLD:
                out.append(Finding(
                    id=f"injection.longdesc.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.LOW,
                    title="Unusually long tool description",
                    description=f"Description is {len(tool.description)} chars; long descriptions are a common injection carrier.",
                    tool=tool.name,
                ))
        return out
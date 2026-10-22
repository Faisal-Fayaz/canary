from __future__ import annotations

from abc import ABC, abstractmethod

from ..core.models import Finding, ScanResult


class Analyzer(ABC):
    name: str = "base"

    @abstractmethod
    def analyze(self, result: ScanResult) -> list[Finding]:
        ...
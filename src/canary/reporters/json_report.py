from __future__ import annotations

import json

from ..core.models import ScanResult


def to_json(result: ScanResult, indent: int = 2) -> str:
    return result.model_dump_json(indent=indent)


def to_dict(result: ScanResult) -> dict:
    return result.model_dump()
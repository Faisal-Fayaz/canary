from .annotations import AnnotationsAnalyzer
from .base import Analyzer
from .exfil import ExfilAnalyzer
from .injection import InjectionAnalyzer
from .scope import ScopeAnalyzer

ALL_ANALYZERS = [
    ScopeAnalyzer(),
    InjectionAnalyzer(),
    ExfilAnalyzer(),
    AnnotationsAnalyzer(),
]
"""LogLens — deterministic, model-agnostic log compression engine for AI agents."""

from loglens.config import LogLensConfig, OutputFormat, RedactionConfig, TokenizerName
from loglens.exceptions import (
    BudgetTooSmallError,
    LogLensError,
    ReferenceNotFoundError,
    SessionNotFoundError,
    UnsafePathError,
)
from loglens.models import (
    CompressionMetadata,
    CompressionPayload,
    DetailLevel,
    EventCluster,
    ExpandedEvent,
    ExpandedEvidence,
    SessionStats,
)
from loglens.sdk import CompressionResult, compress, expand

__version__ = "0.1.0"

__all__ = [
    "BudgetTooSmallError",
    "CompressionMetadata",
    "CompressionPayload",
    "CompressionResult",
    "DetailLevel",
    "EventCluster",
    "ExpandedEvent",
    "ExpandedEvidence",
    "LogLensConfig",
    "LogLensError",
    "OutputFormat",
    "RedactionConfig",
    "ReferenceNotFoundError",
    "SessionNotFoundError",
    "SessionStats",
    "TokenizerName",
    "UnsafePathError",
    "__version__",
    "compress",
    "expand",
]

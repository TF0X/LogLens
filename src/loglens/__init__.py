"""LogLens — deterministic, model-agnostic log compression engine for AI agents."""

from loglens.config import (
    EvidenceStoreConfig,
    LogLensConfig,
    OutputFormat,
    PerformanceConfig,
    RedactionConfig,
    TokenizerName,
    resolve_worker_count,
)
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
    "EvidenceStoreConfig",
    "ExpandedEvent",
    "ExpandedEvidence",
    "LogLensConfig",
    "LogLensError",
    "OutputFormat",
    "PerformanceConfig",
    "RedactionConfig",
    "ReferenceNotFoundError",
    "SessionNotFoundError",
    "SessionStats",
    "TokenizerName",
    "UnsafePathError",
    "__version__",
    "compress",
    "expand",
    "resolve_worker_count",
]

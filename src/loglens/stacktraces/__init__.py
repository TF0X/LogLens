"""Stack trace fingerprinting and folding package."""

from loglens.stacktraces.fingerprint import (
    ParsedStackTrace,
    StackFrame,
    is_framework_frame,
    parse_stack_trace,
)
from loglens.stacktraces.folding import StackTraceAggregator, fold_recursive_frames

__all__ = [
    "ParsedStackTrace",
    "StackFrame",
    "StackTraceAggregator",
    "fold_recursive_frames",
    "is_framework_frame",
    "parse_stack_trace",
]

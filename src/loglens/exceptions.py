"""Custom exceptions for LogLens."""

from __future__ import annotations


class LogLensError(Exception):
    """Base exception for all LogLens errors."""


class BudgetTooSmallError(LogLensError):
    """Raised when the token budget cannot fit mandatory metadata/header output."""

    def __init__(self, requested_budget: int, minimum_required: int, tokenizer_name: str) -> None:
        self.requested_budget = requested_budget
        self.minimum_required = minimum_required
        self.tokenizer_name = tokenizer_name
        super().__init__(
            f"Token budget ({requested_budget}) is too small for mandatory metadata "
            f"(minimum required: {minimum_required} tokens using {tokenizer_name})."
        )


class SessionNotFoundError(LogLensError):
    """Raised when a requested analysis session does not exist."""


class ReferenceNotFoundError(LogLensError):
    """Raised when a requested event cluster reference does not exist in a session."""


class UnsafePathError(LogLensError):
    """Raised when a file path fails security validation."""


class SourceModifiedError(LogLensError):
    """Raised when a referenced source file has been modified since indexing."""

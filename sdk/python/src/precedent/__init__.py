"""Precedent: guardrails that learn from real AI incidents."""
from .client import (ApprovalRequired, AuthenticationError, BlockedError, Precedent, PrecedentError, RateLimitError,
                     ScanResult, ScopeSession)
from .wrappers import guard_anthropic, guard_openai, guard_tool

__all__ = ["Precedent", "ScanResult", "ScopeSession", "ApprovalRequired", "PrecedentError", "AuthenticationError", "RateLimitError",
           "BlockedError", "guard_openai", "guard_anthropic", "guard_tool"]
__version__ = "1.0.0"

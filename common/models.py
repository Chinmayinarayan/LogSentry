"""
Compatibility facade re-exporting shared LogSentry data models from `src.common.models`.

Allows callers to import `from common.models import LogEvent, ...` without duplicating definitions.
"""

from src.common.models import LogEvent, AlertRecord, QuarantineRecord, UserSession

__all__ = ["LogEvent", "AlertRecord", "QuarantineRecord", "UserSession"]

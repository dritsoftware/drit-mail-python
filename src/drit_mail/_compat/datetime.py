"""Date/time rules shared by MAPI, PST, and RFC implementations."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_HUNDREDS_OF_NANOSECONDS = 10_000_000


def ensure_utc(value: datetime) -> datetime:
    """Return an aware UTC datetime; reject ambiguous naive values."""

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC)


def datetime_to_filetime(value: datetime) -> int:
    """Convert a UTC datetime to a Windows FILETIME integer."""

    utc = ensure_utc(value)
    delta = utc - _FILETIME_EPOCH
    return (delta.days * 86_400 + delta.seconds) * _HUNDREDS_OF_NANOSECONDS + delta.microseconds * 10


def filetime_to_datetime(value: int) -> datetime:
    """Convert a Windows FILETIME integer to an aware UTC datetime."""

    if value < 0:
        raise ValueError("FILETIME cannot be negative")
    seconds, remainder = divmod(value, _HUNDREDS_OF_NANOSECONDS)
    return _FILETIME_EPOCH + timedelta(seconds=seconds, microseconds=remainder // 10)

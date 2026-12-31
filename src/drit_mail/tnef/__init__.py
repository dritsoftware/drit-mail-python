"""TNEF (winmail.dat) parsing and model adapters."""

from .parser import (
    TnefAttribute,
    TnefAttributeType,
    TnefChecksumError,
    TnefDataType,
    TnefError,
    TnefFile,
    TnefLevel,
    TnefMessage,
    TnefParseError,
    TnefParser,
    TnefUnsupportedError,
    load_tnef,
    parse_tnef,
)

__all__ = [
    "TnefAttribute",
    "TnefAttributeType",
    "TnefChecksumError",
    "TnefDataType",
    "TnefError",
    "TnefFile",
    "TnefLevel",
    "TnefMessage",
    "TnefParseError",
    "TnefParser",
    "TnefUnsupportedError",
    "load_tnef",
    "parse_tnef",
]

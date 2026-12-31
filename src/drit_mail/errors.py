"""The base class of the errors of the library."""


class DritMailError(Exception):
    """Base class of every error that DRIT.Mail raises about data, protocols or unsupported features."""


__all__ = ["DritMailError"]

"""RFC-style transport headers used by MAPI messages."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from email.header import decode_header


class MailHeader:
    """One header field; the raw value is preserved exactly after unfolding."""

    def __init__(self, name: str, value: str = "", changed: Callable[[], None] | None = None) -> None:
        if name is None:
            raise TypeError("name cannot be None")
        self.name = name
        self._value = value or ""
        self._changed = changed

    @property
    def value(self) -> str:
        return self._value

    @value.setter
    def value(self, value: str | None) -> None:
        self._value = value or ""
        if self._changed:
            self._changed()

    @property
    def decoded_value(self) -> str:
        try:
            parts: list[str] = []
            for value, charset in decode_header(self._value):
                if isinstance(value, bytes):
                    parts.append(value.decode(charset or "ascii", errors="replace"))
                else:
                    parts.append(value)
            return "".join(parts)
        except (LookupError, UnicodeError, ValueError):
            return self._value

    def __str__(self) -> str:
        return f"{self.name}: {self._value}"


class MailHeaderCollection:
    """Ordered, case-insensitive, duplicate-preserving header collection."""

    def __init__(self, sync_callback: Callable[[str], None] | None = None) -> None:
        self._headers: list[MailHeader] = []
        self._sync_callback = sync_callback

    def __len__(self) -> int:
        return len(self._headers)

    def __iter__(self) -> Iterator[MailHeader]:
        return iter(self._headers)

    def __getitem__(self, index: int | str) -> MailHeader | str | None:
        if isinstance(index, str):
            return self._first(index)
        return self._headers[index].value

    def _first(self, name: str) -> MailHeader | None:
        folded = name.casefold()
        return next((header for header in self._headers if header.name.casefold() == folded), None)

    def add(self, name: str | MailHeader, value: str | None = None) -> MailHeader:
        header = name if isinstance(name, MailHeader) else MailHeader(name, value or "")
        owned = MailHeader(header.name, header.value, self._sync)
        self._headers.append(owned)
        self._sync()
        return owned

    def remove(self, name: str) -> int:
        folded = name.casefold()
        old_count = len(self._headers)
        self._headers[:] = [h for h in self._headers if h.name.casefold() != folded]
        removed = old_count - len(self._headers)
        if removed:
            self._sync()
        return removed

    def clear(self) -> None:
        if self._headers:
            self._headers.clear()
            self._sync()

    def set(self, name: str, value: str) -> MailHeader:
        self.remove(name)
        return self.add(name, value)

    def contains(self, name: str) -> bool:
        return self._first(name) is not None

    def get_value(self, name: str, default: str | None = None) -> str | None:
        header = self._first(name)
        return header.value if header is not None else default

    def get_decoded_value(self, name: str, default: str | None = None) -> str | None:
        header = self._first(name)
        return header.decoded_value if header is not None else default

    def get_all(self, name: str) -> list[MailHeader]:
        folded = name.casefold()
        return [h for h in self._headers if h.name.casefold() == folded]

    def to_header_string(self) -> str:
        return "".join(f"{header}\r\n" for header in self._headers)

    @classmethod
    def parse(
        cls, header_block: str | bytes | None, sync_callback: Callable[[str], None] | None = None
    ) -> MailHeaderCollection:
        collection = cls(sync_callback)
        if not header_block:
            return collection
        text = header_block.decode("utf-8", errors="replace") if isinstance(header_block, bytes) else header_block
        # Unfold before parsing, but stop at the message body separator.
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        logical: list[str] = []
        for line in lines:
            if not line:
                break
            if line[:1] in (" ", "\t") and logical:
                logical[-1] += " " + line.strip()
            else:
                logical.append(line)
        for line in logical:
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            name = name.strip()
            if name:
                collection._headers.append(MailHeader(name, value.strip(), collection._sync))
        return collection

    def _sync(self) -> None:
        if self._sync_callback:
            self._sync_callback(self.to_header_string())

    def clone(self) -> MailHeaderCollection:
        clone = MailHeaderCollection()
        for header in self._headers:
            clone._headers.append(MailHeader(header.name, header.value, clone._sync))
        return clone

    count = property(lambda self: len(self))


__all__ = ["MailHeader", "MailHeaderCollection"]

"""The messaging model of a PST file: folders, messages and the file itself."""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from drit_mail.errors import DritMailError
from drit_mail.mapi.enums import Importance, Priority, Sensitivity
from drit_mail.mapi.models import (
    MapiAppointment,
    MapiAttachment,
    MapiContact,
    MapiEmailMessage,
    MapiFolder,
    MapiMessage,
    MapiRecipient,
    MapiTask,
)
from drit_mail.pst._format import FormatError, PstFormat

if TYPE_CHECKING:
    from .real import PstMessageStoreWriter


class PstError(DritMailError, ValueError):
    """Base class of the errors of PST and OST files."""


class PstParseError(PstError):
    """The data is not a PST or OST file that can be read, or it is damaged."""


class PstUnsupportedFormatError(PstParseError):
    """The file uses a variant or an encryption that is not supported."""


class PstAttachment(MapiAttachment):
    """Attachment model stored by :class:`PstMessage`."""


class PstRecipient(MapiRecipient):
    """Recipient model stored by :class:`PstMessage`."""


class PstMessage(MapiEmailMessage):
    """MAPI email message with PST-friendly convenience constructors."""

    def __init__(self, subject: str | None = None, body: str | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        if subject is not None:
            self.subject = subject
        if body is not None:
            self.body = body

    @classmethod
    def from_mapi(cls, source: MapiMessage) -> PstMessage:
        result = cls(properties=source.properties.as_dict())
        result.from_item(source)
        return result

    def to_mapi(self) -> MapiEmailMessage:
        result = MapiEmailMessage(properties=self.properties.as_dict())
        result.from_item(self)
        return result

    def to_msg(self) -> Any:
        import copy

        from drit_mail.msg import MsgMapiMessage

        result = MsgMapiMessage(properties=self.properties.as_dict())
        result.recipients.extend(copy.deepcopy(list(self.recipients)))
        result.attachments.extend(copy.deepcopy(list(self.attachments)))
        return result

    @classmethod
    def from_msg(cls, source: Any) -> PstMessage:
        import copy

        result = cls(properties=source.properties.as_dict())
        result.recipients.extend(copy.deepcopy(list(source.recipients)))
        result.attachments.extend(copy.deepcopy(list(source.attachments)))
        return result


class PstAppointment(MapiAppointment):
    """Calendar appointment persisted by the canonical PST container."""

    @classmethod
    def from_mapi(cls, source: MapiMessage) -> PstAppointment:
        result = cls(properties=source.properties.as_dict())
        result.from_item(source)
        return result


class PstTask(MapiTask):
    """Task persisted by the canonical PST container."""

    @classmethod
    def from_mapi(cls, source: MapiMessage) -> PstTask:
        result = cls(properties=source.properties.as_dict())
        result.from_item(source)
        return result


class PstContact(MapiContact):
    """Contact persisted by a real or canonical PST container."""

    @classmethod
    def create_new(cls) -> PstContact:
        """A contact with the values that a new item has: normal importance, priority and sensitivity, no receipts."""
        result = cls()
        result.message_class = "IPM.Contact"
        result.alternate_recipient_allowed = True
        result.importance = Importance.NORMAL
        result.priority = Priority.NORMAL
        result.sensitivity = Sensitivity.NORMAL
        result.originator_delivery_report_requested = False
        result.read_receipt_requested = False
        result.client_submit_time = datetime.now(UTC)
        return result

    @classmethod
    def from_mapi(cls, source: MapiMessage) -> PstContact:
        result = cls(properties=source.properties.as_dict())
        result.from_item(source)
        return result


@dataclass(frozen=True)
class OutlookSearchFolder:
    """A search folder of a file that Outlook wrote, as far as it can be read.

    What it searches for is in a node whose content [MS-PST] leaves out of its scope, so it is not decoded: there
    is no :class:`~drit_mail.pst.SearchFolder` for it, and a store written from the model does not have it.
    ``results`` are the messages that Outlook last stored as found.
    """

    name: str
    parent: PstFolder | None
    results: tuple[PstMessage, ...]
    properties: Mapping[Any, Any]


class PstFolder(MapiFolder):
    """Folder hierarchy node containing messages and child folders."""

    def __init__(
        self,
        name: str = "",
        *,
        parent: PstFolder | None = None,
        properties: Any = None,
        messages: Iterable[PstMessage] | None = None,
        folders: Iterable[PstFolder] | None = None,
        **values: Any,
    ) -> None:
        super().__init__(properties=properties, **values)
        if name:
            self.display_name = name
        self.parent = parent
        self.messages: list[Any] = []
        self.subfolders: list[PstFolder] = []
        for message in messages or ():
            self.add_message(message)
        for folder in folders or ():
            self.add_folder(folder)

    @property
    def name(self) -> str:
        return str(self.display_name or "")

    @name.setter
    def name(self, value: str) -> None:
        self.display_name = value

    @property
    def folders(self) -> list[PstFolder]:
        return self.subfolders

    @property
    def children(self) -> tuple[PstFolder, ...]:
        return tuple(self.subfolders)

    @property
    def content_count(self) -> int:
        return len(self.messages)

    @property
    def has_subfolders(self) -> bool:
        return bool(self.subfolders)

    def add_folder(self, folder: PstFolder | str) -> PstFolder:
        result = folder if isinstance(folder, PstFolder) else PstFolder(str(folder))
        if result.parent is not None and result.parent is not self:
            result.parent.remove_folder(result)
        result.parent = self
        if result not in self.subfolders:
            self.subfolders.append(result)
        return result

    def remove_folder(self, folder: PstFolder) -> bool:
        try:
            self.subfolders.remove(folder)
        except ValueError:
            return False
        folder.parent = None
        return True

    def add_message(self, message: PstMessage | MapiMessage) -> Any:
        if isinstance(message, (PstMessage, PstAppointment, PstTask, PstContact)):
            result = message
        elif isinstance(message, MapiContact):
            result = PstContact.from_mapi(message)
        elif isinstance(message, MapiAppointment):
            result = PstAppointment.from_mapi(message)
        elif isinstance(message, MapiTask):
            result = PstTask.from_mapi(message)
        else:
            result = PstMessage.from_mapi(message)
        self.messages.append(result)
        return result

    def remove_message(self, message: PstMessage) -> bool:
        try:
            self.messages.remove(message)
        except ValueError:
            return False
        return True

    def iter_messages(self, *, recursive: bool = False) -> Iterator[PstMessage]:
        yield from self.messages
        if recursive:
            for folder in self.subfolders:
                yield from folder.iter_messages(recursive=True)

    def walk(self) -> Iterator[PstFolder]:
        yield self
        for folder in self.subfolders:
            yield from folder.walk()


class PstFile:
    """A personal store (``.pst``, or an ``.ost`` to read).

    Writing PST files is experimental: the files pass Microsoft's SCANPST and the readers of other libraries, but
    Outlook itself has not been used to open one. Keep the original of any file that you rewrite.

    The whole store is held in memory, about three times the size of the file while it is read.
    """

    def __init__(self, root: PstFolder | None = None, *, format: PstFormat | str = PstFormat.UNICODE) -> None:
        self.format = PstFormat(format)
        self.root = root or PstFolder("Root")
        self._real_store: PstMessageStoreWriter | None = None
        self._store_information: Any = None
        self._record_key: bytes | None = None

    @classmethod
    def create(
        cls, *, format: PstFormat | str = PstFormat.UNICODE, top_folder_name: str = "Top of Personal Folders"
    ) -> PstFile:
        """A new store with the folders Outlook expects: the top folder with "Deleted Items", and "Search Root"."""
        result = cls(format=format)
        top = result.add_folder(top_folder_name)
        result.add_folder("Search Root")
        result.add_folder("Deleted Items", top)
        return result

    @classmethod
    def load(cls, source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> PstFile:
        """Read a PST or OST file from a path, from bytes or from a binary stream."""
        from .real import PstMessageStoreWriter

        try:
            store = PstMessageStoreWriter.from_bytes(source)
        except FormatError as exc:
            raise PstParseError(str(exc)) from exc
        result = cls(store.root, format=store.format.value)
        result._real_store = store
        return result

    def to_bytes(self) -> bytes:
        """The store as the bytes of a PST file."""
        from .spec_store import build_spec_pst

        return build_spec_pst(self.root, self.format.value, **self._store_identity())

    def save(self, target: str | Path | BinaryIO) -> None:
        """Write the store as a PST file. Writing to a path takes the least memory."""
        if isinstance(target, (str, Path)):
            from .spec_store import save_spec_pst

            save_spec_pst(self.root, target, self.format.value, **self._store_identity())
        else:
            target.write(self.to_bytes())

    def _store_identity(self) -> dict[str, Any]:
        """The name and record key to write the store with; what was read from a file is let go."""
        # a file that was read keeps the name and the record key of its message store; a new one gets a key of its
        # own, which the model keeps for the next time it is written
        information = self.store_information
        self._store_information = information
        self._real_store = None
        key = None if information is None else information.record_key
        if key is None or len(key) != 16:
            key = self._record_key or uuid.uuid4().bytes_le
        self._record_key = key
        return {"display_name": None if information is None else information.display_name, "record_key": key}

    @property
    def store_information(self) -> Any:
        """Name and record key of the message store of a file that was read, else ``None``."""
        if self._real_store is None:
            return self._store_information
        try:
            return self._real_store.store_information()
        except FormatError:
            return None  # a file without a message store node

    @property
    def outlook_search_folders(self) -> tuple[OutlookSearchFolder, ...]:
        """The search folders of a loaded file that Outlook itself made. A saved store does not have them."""
        store = self._real_store
        return () if store is None else tuple(store.outlook_search_folders)

    @property
    def folders(self) -> tuple[PstFolder, ...]:
        """Every folder of the store, the root first."""
        return tuple(self.root.walk())

    @property
    def messages(self) -> tuple[PstMessage, ...]:
        """The messages of all folders."""
        return tuple(self.root.iter_messages(recursive=True))

    def iter_messages(self) -> Iterator[PstMessage]:
        """The messages of all folders, one at a time."""
        return self.root.iter_messages(recursive=True)

    def find_folder(self, name: str) -> PstFolder | None:
        """The first folder with this name, or ``None``."""
        return next((folder for folder in self.root.walk() if folder.name == name), None)

    def add_folder(self, name: str, parent: PstFolder | None = None) -> PstFolder:
        """Add a folder under ``parent``, by default under the root."""
        return (parent or self.root).add_folder(name)

    def add_message(self, message: PstMessage | MapiMessage, folder: PstFolder | None = None) -> Any:
        """Add a message to ``folder``, by default to the root."""
        return (folder or self.root).add_message(message)


__all__ = [
    "OutlookSearchFolder",
    "PstAppointment",
    "PstAttachment",
    "PstContact",
    "PstError",
    "PstFile",
    "PstFolder",
    "PstMessage",
    "PstParseError",
    "PstRecipient",
    "PstTask",
    "PstUnsupportedFormatError",
]

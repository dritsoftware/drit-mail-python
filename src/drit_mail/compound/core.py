"""Focused OLE Compound File (MS-CFB) reader and deterministic writer.

The implementation targets ordinary v3/v4 compound files used by mail formats:
directory trees, FAT/DIFAT, MiniFAT, and mutable byte streams. Unsupported
exotic features are reported as format errors rather than guessed.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, overload
from uuid import UUID

from drit_mail.errors import DritMailError

_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_HEADER_SIZE = 512
_FREESECT = -1
_ENDOFCHAIN = -2
_FATSECT = -3
_DIFSECT = -4
_NOSTREAM = -1
_MAX_REGULAR_NAME = 31


class CompoundError(DritMailError, ValueError):
    """Base class for malformed compound files and invalid mutations."""


class CompoundFormatError(CompoundError):
    """The input is not a supported, structurally valid compound file."""


class CompoundChainError(CompoundFormatError):
    """A FAT, DIFAT, or MiniFAT chain is cyclic or out of range."""


class CompoundValidationError(CompoundError):
    """A requested mutation violates compound-file invariants."""


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    code: str
    message: str
    location: str = ""
    severity: str = "error"


@dataclass(frozen=True, slots=True)
class ValidationReport(Sequence[ValidationIssue]):
    issues: tuple[ValidationIssue, ...] = ()

    @property
    def valid(self) -> bool:
        return not any(issue.severity == "error" for issue in self.issues)

    @property
    def errors(self) -> tuple[ValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == "error")

    def __len__(self) -> int:
        return len(self.issues)

    @overload
    def __getitem__(self, index: int) -> ValidationIssue: ...

    @overload
    def __getitem__(self, index: slice) -> tuple[ValidationIssue, ...]: ...

    def __getitem__(self, index: int | slice) -> ValidationIssue | tuple[ValidationIssue, ...]:
        return self.issues[index]

    def __iter__(self) -> Iterator[ValidationIssue]:
        return iter(self.issues)


@dataclass(slots=True)
class _Entry:
    name: str
    kind: int
    parent: _Entry | None = None
    data: bytearray = field(default_factory=bytearray)
    clsid: UUID = UUID(int=0)
    state_bits: int = 0
    creation_time: int = 0
    modified_time: int = 0
    entry_id: int = 0
    left_id: int = _NOSTREAM
    right_id: int = _NOSTREAM
    child_id: int = _NOSTREAM
    loaded_start: int = _NOSTREAM
    loaded_size: int = 0
    children: dict[str, _Entry] = field(default_factory=dict)
    red: bool = False

    @property
    def is_storage(self) -> bool:
        return self.kind in (1, 5)


class CompoundStream:
    """A mutable stream entry backed by its owning :class:`CompoundFile`."""

    def __init__(self, entry: _Entry, owner: CompoundFile) -> None:
        self._entry = entry
        self._owner = owner

    @property
    def name(self) -> str:
        return self._entry.name

    @property
    def path(self) -> str:
        return self._owner._entry_path(self._entry)

    @property
    def clsid(self) -> UUID:
        return self._entry.clsid

    @clsid.setter
    def clsid(self, value: UUID | str) -> None:
        self._entry.clsid = value if isinstance(value, UUID) else UUID(str(value))
        self._owner._dirty = True

    @property
    def size(self) -> int:
        return len(self._entry.data)

    @property
    def data(self) -> bytes:
        return bytes(self._entry.data)

    def read(self, offset: int = 0, length: int | None = None) -> bytes:
        return self.read_range(offset, length)

    def read_range(self, offset: int = 0, length: int | None = None) -> bytes:
        if offset < 0 or (length is not None and length < 0):
            raise ValueError("offset and length must be non-negative")
        if offset > self.size:
            raise ValueError("offset is beyond the end of the stream")
        end = self.size if length is None else min(self.size, offset + length)
        return bytes(self._entry.data[offset:end])

    def write(self, value: bytes | bytearray | memoryview, offset: int = 0) -> None:
        if offset < 0:
            raise ValueError("offset must be non-negative")
        raw = bytes(value)
        if offset > self.size:
            self._entry.data.extend(b"\0" * (offset - self.size))
        end = offset + len(raw)
        if end > self.size:
            self._entry.data.extend(b"\0" * (end - self.size))
        self._entry.data[offset:end] = raw
        self._owner._dirty = True

    def append(self, value: bytes | bytearray | memoryview) -> None:
        self.write(value, self.size)

    def truncate(self, size: int = 0) -> None:
        if size < 0:
            raise ValueError("size must be non-negative")
        if size < self.size:
            del self._entry.data[size:]
        elif size > self.size:
            self._entry.data.extend(b"\0" * (size - self.size))
        self._owner._dirty = True


class CompoundStorage:
    """A directory storage. Child names are case-insensitive as required by CFB."""

    def __init__(self, entry: _Entry, owner: CompoundFile) -> None:
        self._entry = entry
        self._owner = owner

    @property
    def name(self) -> str:
        return self._entry.name

    @property
    def path(self) -> str:
        return self._owner._entry_path(self._entry)

    @property
    def clsid(self) -> UUID:
        return self._entry.clsid

    @clsid.setter
    def clsid(self, value: UUID | str) -> None:
        self._entry.clsid = value if isinstance(value, UUID) else UUID(str(value))
        self._owner._dirty = True

    def _find(self, name: str) -> _Entry | None:
        return self._entry.children.get(name.casefold())

    @property
    def children(self) -> tuple[CompoundStorage | CompoundStream, ...]:
        return tuple(self.iter_entries())

    @property
    def storages(self) -> tuple[CompoundStorage, ...]:
        return tuple(CompoundStorage(child, self._owner) for child in self._sorted_children() if child.is_storage)

    @property
    def streams(self) -> tuple[CompoundStream, ...]:
        return tuple(CompoundStream(child, self._owner) for child in self._sorted_children() if not child.is_storage)

    def get_entry(self, name: str) -> CompoundStorage | CompoundStream | None:
        found = self._find(name)
        if found is None:
            return None
        return CompoundStorage(found, self._owner) if found.is_storage else CompoundStream(found, self._owner)

    def iter_entries(self) -> Iterator[CompoundStorage | CompoundStream]:
        for child in self._sorted_children():
            yield (CompoundStorage(child, self._owner) if child.is_storage else CompoundStream(child, self._owner))

    def _sorted_children(self) -> list[_Entry]:
        return sorted(self._entry.children.values(), key=lambda e: (e.name.casefold(), e.name))

    def create_storage(self, name: str, clsid: UUID | str | None = None) -> CompoundStorage:
        self._validate_child_name(name)
        if self._find(name) is not None:
            raise CompoundValidationError(f"entry already exists: {self.path}/{name}")
        child = _Entry(name, 1, self._entry)
        if clsid is not None:
            child.clsid = clsid if isinstance(clsid, UUID) else UUID(str(clsid))
        self._entry.children[name.casefold()] = child
        self._owner._dirty = True
        return CompoundStorage(child, self._owner)

    def ensure_storage(self, name: str) -> CompoundStorage:
        existing = self._find(name)
        if existing is not None:
            if not existing.is_storage:
                raise CompoundValidationError(f"entry is a stream, not a storage: {self.path}/{name}")
            return CompoundStorage(existing, self._owner)
        return self.create_storage(name)

    def create_stream(self, name: str, data: bytes | bytearray | memoryview = b"") -> CompoundStream:
        self._validate_child_name(name)
        if self._find(name) is not None:
            raise CompoundValidationError(f"entry already exists: {self.path}/{name}")
        child = _Entry(name, 2, self._entry, data=bytearray(data))
        self._entry.children[name.casefold()] = child
        self._owner._dirty = True
        return CompoundStream(child, self._owner)

    def get_storage(self, name: str) -> CompoundStorage | None:
        found = self._find(name)
        if found is None:
            return None
        if not found.is_storage:
            raise CompoundValidationError(f"entry is a stream, not a storage: {self.path}/{name}")
        return CompoundStorage(found, self._owner)

    def get_stream(self, name: str) -> CompoundStream | None:
        found = self._find(name)
        if found is None:
            return None
        if found.is_storage:
            raise CompoundValidationError(f"entry is a storage, not a stream: {self.path}/{name}")
        return CompoundStream(found, self._owner)

    def remove_storage(self, name: str) -> bool:
        found = self._find(name)
        if found is None:
            return False
        if not found.is_storage:
            raise CompoundValidationError(f"entry is a stream, not a storage: {self.path}/{name}")
        del self._entry.children[name.casefold()]
        self._owner._dirty = True
        return True

    def remove_stream(self, name: str) -> bool:
        found = self._find(name)
        if found is None:
            return False
        if found.is_storage:
            raise CompoundValidationError(f"entry is a storage, not a stream: {self.path}/{name}")
        del self._entry.children[name.casefold()]
        self._owner._dirty = True
        return True

    @staticmethod
    def _validate_child_name(name: str) -> None:
        if not isinstance(name, str) or not name or len(name) > _MAX_REGULAR_NAME:
            raise CompoundValidationError("CFB names must contain 1..31 Unicode characters")
        if "\0" in name:
            raise CompoundValidationError("CFB names cannot contain NUL")

    add_storage = create_storage
    add_stream = create_stream
    open_storage = get_storage
    open_stream = get_stream


class CompoundFile:
    """Read, inspect, mutate, and deterministically write an MS-CFB file."""

    def __init__(self, root: _Entry, *, header: dict[str, int] | None = None) -> None:
        self._root = root
        self._header = header or {"major_version": 3, "sector_size": 512, "mini_sector_size": 64}
        self._dirty = True
        self.code_page = 1252
        #: Deviations from MS-CFB that the reader tolerated (empty for a clean file).
        self.issues: list[str] = []

    @property
    def root(self) -> CompoundStorage:
        return CompoundStorage(self._root, self)

    @property
    def root_storage(self) -> CompoundStorage:
        return self.root

    @classmethod
    def create(cls, *, code_page: int = 1252) -> CompoundFile:
        result = cls(_Entry("Root Entry", 5))
        result.code_page = code_page
        return result

    @classmethod
    def from_bytes(cls, value: bytes | bytearray | memoryview, *, strict: bool = False) -> CompoundFile:
        """Parse a compound file.

        The default reader accepts what Windows and ``olefile`` accept: Outlook
        writes files whose header counts, reserved bytes, FAT markers and
        directory links do not follow the specification to the letter, and a
        file that was cut short still holds most of its streams. Every
        deviation is recorded in :attr:`issues`. ``strict=True`` raises on the
        first deviation instead.
        """
        return cls._parse(bytes(value), strict=strict)

    @classmethod
    def open(
        cls,
        source: str | Path | bytes | bytearray | memoryview | BinaryIO,
        *,
        strict: bool = False,
    ) -> CompoundFile:
        if isinstance(source, (bytes, bytearray, memoryview)):
            return cls.from_bytes(source, strict=strict)
        if isinstance(source, (str, Path)):
            return cls.from_bytes(Path(source).read_bytes(), strict=strict)
        try:
            return cls.from_bytes(source.read(), strict=strict)
        except AttributeError as exc:
            raise TypeError("source must be a path, bytes, or binary stream") from exc

    def __enter__(self) -> CompoundFile:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def get_storage(self, path: str) -> CompoundStorage | None:
        entry = self._get_path(path, storage=True)
        return None if entry is None else CompoundStorage(entry, self)

    def get_stream(self, path: str) -> CompoundStream | None:
        entry = self._get_path(path, storage=False)
        return None if entry is None else CompoundStream(entry, self)

    def create_storage(self, path: str, clsid: UUID | str | None = None) -> CompoundStorage:
        parent, name = self._parent_path(path)
        return self._storage_for_path(parent).create_storage(name, clsid)

    def ensure_storage(self, path: str) -> CompoundStorage:
        current = self.root
        for name in self._parts(path):
            current = current.ensure_storage(name)
        return current

    def create_stream(self, path: str, data: bytes | bytearray | memoryview = b"") -> CompoundStream:
        parent, name = self._parent_path(path)
        return self._storage_for_path(parent).create_stream(name, data)

    def remove_storage(self, path: str) -> bool:
        parent, name = self._parent_path(path)
        return self._storage_for_path(parent).remove_storage(name)

    def remove_stream(self, path: str) -> bool:
        parent, name = self._parent_path(path)
        return self._storage_for_path(parent).remove_stream(name)

    def validate(self) -> ValidationReport:
        issues: list[ValidationIssue] = []
        if self._root.kind != 5 or self._root.name != "Root Entry":
            issues.append(ValidationIssue("root", "root entry is missing or has an invalid name", "/"))
        seen: set[int] = set()

        def visit(entry: _Entry) -> None:
            marker = id(entry)
            if marker in seen:
                issues.append(ValidationIssue("cycle", "directory graph contains a cycle", self._entry_path(entry)))
                return
            seen.add(marker)
            if len(entry.name) > _MAX_REGULAR_NAME or "\0" in entry.name:
                issues.append(
                    ValidationIssue("name", "entry name is not representable in CFB", self._entry_path(entry))
                )
            names: set[str] = set()
            for child in entry.children.values():
                key = child.name.casefold()
                if key in names:
                    issues.append(ValidationIssue("duplicate-name", "duplicate child name", self._entry_path(entry)))
                names.add(key)
                visit(child)

        visit(self._root)
        return ValidationReport(tuple(issues))

    def to_bytes(self) -> bytes:
        report = self.validate()
        if not report.valid:
            raise CompoundValidationError("cannot serialize invalid compound file: " + report.errors[0].message)
        return self._serialize()

    @overload
    def save(self, target: None = None) -> bytes: ...
    @overload
    def save(self, target: str | Path | BinaryIO) -> None: ...
    def save(self, target: str | Path | BinaryIO | None = None) -> bytes | None:
        value = self.to_bytes()
        if target is None:
            return value
        if isinstance(target, (str, Path)):
            Path(target).write_bytes(value)
        else:
            target.write(value)
        return None

    def _parts(self, path: str) -> list[str]:
        if not isinstance(path, str):
            raise TypeError("path must be a string")
        return [part for part in path.replace("\\", "/").split("/") if part]

    def _parent_path(self, path: str) -> tuple[str, str]:
        parts = self._parts(path)
        if not parts:
            raise CompoundValidationError("an entry path is required")
        return "/".join(parts[:-1]), parts[-1]

    def _storage_for_path(self, path: str) -> CompoundStorage:
        current = self.root
        for part in self._parts(path):
            next_storage = current.get_storage(part)
            if next_storage is None:
                raise CompoundValidationError(f"storage does not exist: {path}")
            current = next_storage
        return current

    def _get_path(self, path: str, *, storage: bool) -> _Entry | None:
        current = self._root
        parts = self._parts(path)
        for index, part in enumerate(parts):
            child = current.children.get(part.casefold())
            if child is None:
                return None
            if index < len(parts) - 1 and not child.is_storage:
                return None
            current = child
        if not parts:
            return current if storage else None
        return current if current.is_storage == storage else None

    def _entry_path(self, entry: _Entry) -> str:
        names: list[str] = []
        current = entry
        while current is not self._root:
            names.append(current.name)
            if current.parent is None:
                break
            current = current.parent
        return "/" + "/".join(reversed(names))

    @staticmethod
    def _parse(data: bytes, strict: bool = False) -> CompoundFile:
        issues: list[str] = []

        def problem(message: str, error: type[CompoundError] = CompoundFormatError) -> None:
            if strict:
                raise error(message)
            issues.append(message)

        if len(data) < _HEADER_SIZE:
            raise CompoundFormatError("truncated CFB header: expected 512 bytes")
        if data[:8] != _SIGNATURE:
            raise CompoundFormatError("invalid CFB signature")
        minor, major, byte_order, sector_shift, mini_shift = struct.unpack_from("<HHHHH", data, 24)
        if major not in (3, 4):
            raise CompoundFormatError(f"unsupported CFB major version: {major}")
        if byte_order != 0xFFFE:
            raise CompoundFormatError("invalid CFB byte order")
        if sector_shift not in (9, 12) or (major == 3 and sector_shift != 9):
            raise CompoundFormatError("invalid sector shift for CFB version")
        if mini_shift != 6:
            raise CompoundFormatError("unsupported mini-sector shift")
        if data[34:40] != b"\0" * 6:
            problem("reserved CFB header bytes are not zero")
        sector_size = 1 << sector_shift
        if (len(data) - _HEADER_SIZE) % sector_size:
            problem("truncated CFB sector data", CompoundFormatError)
            # A last sector that the file ends in the middle of reads as zeros
            # after the bytes that are there.
            padding = sector_size - (len(data) - _HEADER_SIZE) % sector_size
            data = data + b"\0" * padding
        sector_count = (len(data) - _HEADER_SIZE) // sector_size
        (
            num_dir,
            num_fat,
            first_dir,
            _,
            mini_cutoff,
            first_mini,
            num_mini,
            first_difat,
            num_difat,
        ) = struct.unpack_from("<IIiIIiIiI", data, 40)
        if mini_cutoff != 4096:
            problem("unsupported mini-stream cutoff")
            mini_cutoff = 4096

        def sector_bytes(sid: int) -> bytes:
            if sid < 0 or sid >= sector_count:
                raise CompoundChainError(f"sector id out of range: {sid}")
            start = _HEADER_SIZE + sid * sector_size
            return data[start : start + sector_size]

        difat_ids = [value for value in struct.unpack_from("<109i", data, 76) if value != _FREESECT]
        if num_difat:
            if first_difat < 0:
                raise CompoundFormatError("DIFAT chain is missing")
            seen_difat: set[int] = set()
            sid = first_difat
            while sid != _ENDOFCHAIN:
                if sid in seen_difat:
                    raise CompoundChainError("cyclic DIFAT chain")
                seen_difat.add(sid)
                raw = sector_bytes(sid)
                slots = sector_size // 4 - 1
                difat_ids.extend(struct.unpack_from(f"<{slots}i", raw, 0))
                sid = struct.unpack_from("<i", raw, sector_size - 4)[0]
            if len(seen_difat) != num_difat:
                problem("DIFAT sector count does not match header")
        elif first_difat not in (_ENDOFCHAIN, _FREESECT):
            problem("unexpected DIFAT sector without DIFAT count")
        difat_ids = [sid for sid in difat_ids if sid != _FREESECT]
        if any(sid < 0 or sid >= sector_count for sid in difat_ids):
            problem("DIFAT contains an out-of-range sector", CompoundChainError)
            difat_ids = [sid for sid in difat_ids if 0 <= sid < sector_count]
        if len(difat_ids) != num_fat:
            problem("DIFAT/FAT count mismatch")
        if len(set(difat_ids)) != len(difat_ids):
            problem("duplicate FAT sector in DIFAT")
            difat_ids = list(dict.fromkeys(difat_ids))

        fat: list[int] = []
        fat_sector_set = set(difat_ids)
        for sid in difat_ids:
            values = struct.unpack(f"<{sector_size // 4}i", sector_bytes(sid))
            fat.extend(values)
        for sid in difat_ids:
            if sid >= len(fat) or fat[sid] != _FATSECT:
                problem("FAT sector is not marked FATSECT")
                break

        def chain(start: int, label: str, *, allow_empty: bool = True) -> list[int]:
            if start in (_NOSTREAM, _ENDOFCHAIN):
                if allow_empty:
                    return []
                raise CompoundChainError(f"{label} has no start sector")
            result: list[int] = []
            seen: set[int] = set()
            sid = start
            while sid != _ENDOFCHAIN:
                if sid in seen:
                    raise CompoundChainError(f"cyclic {label} chain")
                if sid < 0 or sid >= sector_count or sid >= len(fat):
                    raise CompoundChainError(f"out-of-range {label} sector: {sid}")
                if sid in fat_sector_set:
                    raise CompoundChainError(f"{label} points at a FAT sector")
                seen.add(sid)
                result.append(sid)
                nxt = fat[sid]
                if nxt in (_FREESECT, _FATSECT, _DIFSECT):
                    raise CompoundChainError(f"invalid {label} chain marker: {nxt}")
                sid = nxt
            return result

        dir_chain = chain(first_dir, "directory", allow_empty=False)
        if major == 4 and num_dir and len(dir_chain) != num_dir:
            problem("directory sector count does not match header")
        directory_bytes = b"".join(sector_bytes(sid) for sid in dir_chain)
        if len(directory_bytes) < 128 or len(directory_bytes) % 128:
            raise CompoundFormatError("invalid directory stream size")
        entries: list[_Entry] = []
        for offset in range(0, len(directory_bytes), 128):
            raw = directory_bytes[offset : offset + 128]
            name_length = struct.unpack_from("<H", raw, 64)[0]
            kind = raw[66]
            if name_length > 64 or name_length % 2 or (name_length and raw[name_length - 2 : name_length] != b"\0\0"):
                problem("invalid directory entry name length")
                if kind != 0:
                    # The name length is what bounds the name; fall back to
                    # the characters before the first NUL of the 64 bytes.
                    name_length = 0
                    while name_length < 64 and raw[name_length : name_length + 2] != b"\0\0":
                        name_length += 2
                    name_length += 2
                else:
                    name_length = 0
            name = ""
            if name_length:
                try:
                    name = raw[: name_length - 2].decode("utf-16le", errors="strict")
                except UnicodeDecodeError:
                    problem("invalid UTF-16 directory name")
                    name = raw[: name_length - 2].decode("utf-16le", errors="replace")
            if kind not in (0, 1, 2, 5):
                problem(f"invalid directory entry type: {kind}")
                kind = 0
            entry = _Entry(name, kind, clsid=UUID(bytes_le=raw[80:96]))
            entry.left_id, entry.right_id, entry.child_id = struct.unpack_from("<iii", raw, 68)
            entry.state_bits = struct.unpack_from("<I", raw, 96)[0]
            entry.creation_time, entry.modified_time = struct.unpack_from("<QQ", raw, 100)
            entry.loaded_start = struct.unpack_from("<i", raw, 116)[0]
            entry.loaded_size = struct.unpack_from("<Q", raw, 120)[0]
            if major == 3 and entry.loaded_size > 0xFFFFFFFF:
                # A version 3 file has 32 bits of size; the upper half is
                # unspecified and writers leave garbage in it.
                problem("v3 stream size exceeds 32-bit limit")
                entry.loaded_size &= 0xFFFFFFFF
            entries.append(entry)
        if not entries or entries[0].kind != 5:
            raise CompoundFormatError("directory does not contain a valid root entry")
        if entries[0].name != "Root Entry":
            problem("the root entry is not named 'Root Entry'")

        def check_id(value: int, label: str) -> int:
            if value == _NOSTREAM:
                return value
            if value < 0 or value >= len(entries):
                problem(f"{label} directory id out of range: {value}")
                return _NOSTREAM
            return value

        for index, entry in enumerate(entries):
            entry.left_id = check_id(entry.left_id, f"entry {index} left")
            entry.right_id = check_id(entry.right_id, f"entry {index} right")
            entry.child_id = check_id(entry.child_id, f"entry {index} child")
            if entry.kind == 2 and entry.child_id != _NOSTREAM:
                problem("stream entry has a child pointer")
                entry.child_id = _NOSTREAM

        visited: set[int] = {0}

        # The tree is walked with an explicit stack: a chain of 10,000 entries
        # that the file links to one side must not end in a RecursionError.
        def visit_tree(root_child: int, root_parent: _Entry) -> None:
            stack: list[tuple[int, _Entry]] = [(root_child, root_parent)]
            while stack:
                child_id, parent = stack.pop()
                if child_id == _NOSTREAM:
                    continue
                if child_id in visited:
                    problem("cyclic or multiply-linked directory tree", CompoundChainError)
                    continue
                visited.add(child_id)
                child = entries[child_id]
                child.parent = parent
                if child.kind == 0:
                    problem(f"directory entry {child_id} is linked but unallocated")
                else:
                    key = child.name.casefold()
                    if key in parent.children:
                        problem("duplicate case-insensitive directory name")
                    else:
                        parent.children[key] = child
                stack.append((child.left_id, parent))
                stack.append((child.right_id, parent))
                if child.is_storage:
                    stack.append((child.child_id, child))

        visit_tree(entries[0].child_id, entries[0])
        for index, entry in enumerate(entries):
            if entry.kind != 0 and index not in visited and index != 0:
                problem(f"unlinked directory entry: {index}")

        def read_regular(start: int, size: int, label: str) -> bytes:
            if size == 0:
                if start not in (_NOSTREAM, _ENDOFCHAIN):
                    problem(f"empty {label} has a start sector")
                return b""
            ids = chain(start, label, allow_empty=False)
            needed = (size + sector_size - 1) // sector_size
            if len(ids) < needed:
                problem(f"truncated {label} chain", CompoundChainError)
            return b"".join(sector_bytes(sid) for sid in ids[:needed]).ljust(size, b"\0")[:size]

        root = entries[0]
        mini_stream = read_regular(root.loaded_start, root.loaded_size, "root mini-stream")
        mini_ids = chain(first_mini, "MiniFAT") if num_mini else []
        if num_mini and len(mini_ids) != num_mini:
            problem("MiniFAT sector count does not match header")
        minifat: list[int] = []
        for sid in mini_ids:
            minifat.extend(struct.unpack(f"<{sector_size // 4}i", sector_bytes(sid)))

        def read_mini(start: int, size: int) -> bytes:
            if size == 0:
                return b""
            if start < 0 or start >= len(minifat):
                raise CompoundChainError("mini-stream start is out of range")
            ids: list[int] = []
            seen: set[int] = set()
            sid = start
            while sid != _ENDOFCHAIN:
                if sid in seen:
                    raise CompoundChainError("cyclic MiniFAT chain")
                if sid < 0 or sid >= len(minifat):
                    raise CompoundChainError("out-of-range MiniFAT sector")
                seen.add(sid)
                ids.append(sid)
                nxt = minifat[sid]
                if nxt in (_FREESECT, _FATSECT, _DIFSECT):
                    raise CompoundChainError("invalid MiniFAT chain marker")
                sid = nxt
            needed = (size + 63) // 64
            if len(ids) < needed:
                problem("truncated mini-stream chain", CompoundChainError)
            return b"".join(mini_stream[i * 64 : (i + 1) * 64] for i in ids[:needed]).ljust(size, b"\0")[:size]

        for index, entry in enumerate(entries):
            if entry.kind == 2:
                # One damaged stream does not make the other streams unreadable:
                # outside strict mode it reads as far as its chain goes.
                try:
                    if entry.loaded_size < mini_cutoff:
                        entry.data = bytearray(read_mini(entry.loaded_start, entry.loaded_size))
                    else:
                        entry.data = bytearray(read_regular(entry.loaded_start, entry.loaded_size, "stream"))
                except CompoundError as exc:
                    if strict:
                        raise
                    issues.append(f"stream {index} is damaged: {exc}")
                    entry.data = bytearray()
        file = CompoundFile(
            root,
            header={"major_version": major, "sector_size": sector_size, "mini_sector_size": 64},
        )
        file._dirty = False
        file._header.update({"minor_version": minor, "num_fat": num_fat})
        file.issues = issues
        return file

    def _serialize(self) -> bytes:
        sector_size = 512
        mini_size = 64
        cutoff = 4096
        entries: list[_Entry] = []

        def name_order(item: _Entry) -> tuple[int, str]:
            # [MS-CFB] 2.6.4: shorter names first, then the upper-cased names by UTF-16
            # code unit. A reader that searches the tree (Windows, Outlook) needs this
            # order; an alphabetical order makes it miss entries.
            return (len(item.name), item.name.upper())

        def assign(entry: _Entry) -> None:
            entry.entry_id = len(entries)
            entries.append(entry)
            for child in sorted(entry.children.values(), key=name_order):
                assign(child)

        assign(self._root)
        for entry in entries:
            entry.left_id = entry.right_id = entry.child_id = _NOSTREAM
            entry.red = False

        def make_tree(items: list[_Entry]) -> int:
            """Build a balanced tree; the nodes of an incomplete last level are red.

            Every path then has the same number of black nodes and no red node has a
            red child, which is what the red-black tree of [MS-CFB] requires.
            """
            if not items:
                return _NOSTREAM
            full_levels = (len(items) + 1).bit_length() - 1  # levels that are full
            deepest_full = (1 << full_levels) - 1

            def build(low: int, high: int, depth: int) -> int:
                if low >= high:
                    return _NOSTREAM
                mid = (low + high) // 2
                current = items[mid]
                current.left_id = build(low, mid, depth + 1)
                current.right_id = build(mid + 1, high, depth + 1)
                # depth is 0-based: the nodes below the full levels are red
                current.red = depth >= full_levels and len(items) != deepest_full
                return current.entry_id

            return build(0, len(items), 0)

        for entry in entries:
            if entry.is_storage:
                entry.child_id = make_tree(sorted(entry.children.values(), key=name_order))

        mini_entries = [entry for entry in entries if entry.kind == 2 and 0 < len(entry.data) < cutoff]
        mini_fat: list[int] = []
        mini_stream = bytearray()
        for entry in mini_entries:
            entry.loaded_start = len(mini_fat)
            blocks = (len(entry.data) + mini_size - 1) // mini_size
            for block in range(blocks):
                mini_fat.append(entry.loaded_start + block + 1 if block + 1 < blocks else _ENDOFCHAIN)
                part = entry.data[block * mini_size : (block + 1) * mini_size]
                mini_stream.extend(part)
                mini_stream.extend(b"\0" * (mini_size - len(part)))
            entry.loaded_size = len(entry.data)
        for entry in entries:
            if entry.kind == 2 and len(entry.data) < cutoff and entry not in mini_entries:
                # An empty stream starts at ENDOFCHAIN, as [MS-CFB] 2.6.3 says; some
                # readers (olefile) refuse any other value.
                entry.loaded_start = _ENDOFCHAIN
                entry.loaded_size = len(entry.data)

        sectors: list[bytes] = []
        chains: list[list[int]] = []

        def add_chain(payload: bytes) -> list[int]:
            if not payload:
                return []
            ids: list[int] = []
            for offset in range(0, len(payload), sector_size):
                ids.append(len(sectors))
                sectors.append(payload[offset : offset + sector_size].ljust(sector_size, b"\0"))
            chains.append(ids)
            return ids

        root_chain = add_chain(bytes(mini_stream))
        self._root.loaded_start = root_chain[0] if root_chain else _ENDOFCHAIN
        self._root.loaded_size = len(mini_stream)
        regular_entries = [entry for entry in entries if entry.kind == 2 and len(entry.data) >= cutoff]
        for entry in regular_entries:
            chain_ids = add_chain(bytes(entry.data))
            entry.loaded_start = chain_ids[0] if chain_ids else _ENDOFCHAIN
            entry.loaded_size = len(entry.data)

        mini_fat_payload = struct.pack(f"<{len(mini_fat)}i", *mini_fat) if mini_fat else b""
        mini_fat_chain = add_chain(mini_fat_payload)
        directory_count = max(1, (len(entries) * 128 + sector_size - 1) // sector_size)
        directory_payload = bytearray(directory_count * sector_size)
        # The entries after the last one are free: no type, and links that point nowhere.
        for free_offset in range(len(entries) * 128, len(directory_payload), 128):
            struct.pack_into("<iii", directory_payload, free_offset + 68, -1, -1, -1)
        for entry in entries:
            offset = entry.entry_id * 128
            name_bytes = (entry.name + "\0").encode("utf-16le")
            directory_payload[offset : offset + len(name_bytes)] = name_bytes
            struct.pack_into("<H", directory_payload, offset + 64, len(name_bytes))
            directory_payload[offset + 66] = entry.kind
            directory_payload[offset + 67] = 0 if entry.red else 1
            struct.pack_into(
                "<iii",
                directory_payload,
                offset + 68,
                entry.left_id,
                entry.right_id,
                entry.child_id,
            )
            directory_payload[offset + 80 : offset + 96] = entry.clsid.bytes_le
            struct.pack_into("<I", directory_payload, offset + 96, entry.state_bits)
            struct.pack_into("<QQ", directory_payload, offset + 100, entry.creation_time, entry.modified_time)
            struct.pack_into("<i", directory_payload, offset + 116, entry.loaded_start)
            struct.pack_into("<Q", directory_payload, offset + 120, entry.loaded_size)
        directory_chain = add_chain(bytes(directory_payload))

        data_sector_count = len(sectors)
        fat_count, difat_count = 1, 0
        while True:
            total = data_sector_count + fat_count + difat_count
            new_fat_count = (total + 127) // 128
            new_difat_count = max(0, (new_fat_count - 109 + 126) // 127)
            if (new_fat_count, new_difat_count) == (fat_count, difat_count):
                break
            fat_count, difat_count = new_fat_count, new_difat_count
        fat_ids = list(range(data_sector_count, data_sector_count + fat_count))
        difat_ids = list(range(data_sector_count + fat_count, data_sector_count + fat_count + difat_count))
        all_sector_count = data_sector_count + fat_count + difat_count
        fat = [_FREESECT] * (fat_count * 128)
        for ids in chains:
            for first, second in zip(ids, ids[1:], strict=False):
                fat[first] = second
            if ids:
                fat[ids[-1]] = _ENDOFCHAIN
        for sid in fat_ids:
            fat[sid] = _FATSECT
        for sid in difat_ids:
            fat[sid] = _DIFSECT

        output = bytearray(_HEADER_SIZE)
        output[:8] = _SIGNATURE
        struct.pack_into("<HHHHH", output, 24, 0x003E, 3, 0xFFFE, 9, 6)
        struct.pack_into(
            "<IIiIIiIiI",
            output,
            40,
            0,
            fat_count,
            directory_chain[0],
            0,
            cutoff,
            mini_fat_chain[0] if mini_fat_chain else _ENDOFCHAIN,
            len(mini_fat_chain),
            difat_ids[0] if difat_ids else _ENDOFCHAIN,
            difat_count,
        )
        header_fat_ids = fat_ids[:109]
        struct.pack_into("<109i", output, 76, *(header_fat_ids + [_FREESECT] * (109 - len(header_fat_ids))))
        for payload in sectors:
            output.extend(payload)
        for fat_index in range(fat_count):
            values = fat[fat_index * 128 : (fat_index + 1) * 128]
            output.extend(struct.pack("<128i", *values))
        for index in range(difat_count):
            values = fat_ids[109 + index * 127 : 109 + (index + 1) * 127]
            values += [_FREESECT] * (127 - len(values))
            next_sid = difat_ids[index + 1] if index + 1 < len(difat_ids) else _ENDOFCHAIN
            output.extend(struct.pack("<127i", *values) + struct.pack("<i", next_sid))
        if len(output) != _HEADER_SIZE + all_sector_count * sector_size:
            raise AssertionError("internal CFB sector allocation error")
        self._dirty = False
        return bytes(output)

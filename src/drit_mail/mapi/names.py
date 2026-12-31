"""Model names of MAPI property numbers (from the generated :mod:`drit_mail.mapi.catalog`).

A TNEF stream, like a MSG file, identifies a property by number (or by property set and long id for a named
property); the model classes use names. These functions give the name of the model for a number, or ``None``.
"""

from __future__ import annotations

import uuid

from . import catalog

_LID_NAME: dict[tuple[uuid.UUID, int], str] = {
    (uuid.UUID(guid), lid): name
    for name, (guid, lid) in catalog.LID_IDS.items()
    if name in catalog.MODEL_NAMES and name not in catalog.TAG_IDS
}
# ``Location`` is also a property tag (a contact's); the named property of an appointment has the same model name.
_LID_NAME[(uuid.UUID(catalog.LID_IDS["Location"][0]), catalog.LID_IDS["Location"][1])] = "Location"
_TAG_NAME: dict[int, str] = {}
for _name, _tag_id in sorted(catalog.TAG_IDS.items()):
    if _name in catalog.MODEL_NAMES and _tag_id not in _TAG_NAME:
        _TAG_NAME[_tag_id] = _name


# every name that stands for one tag only (``Location`` and ``Html`` are also long ids, so a tag does not find them)
# (``ExceptionReplaceTime`` is the exception: the long id of that name is always held as a named property)
_NAMES_OF_TAG: dict[int, tuple[str, ...]] = {0x1013: ("HtmlBody",), 0x7FF9: ("ExceptionReplaceTime",)}
for _name, _tag_id in sorted(catalog.TAG_IDS.items()):
    if _name not in catalog.LID_IDS:
        _NAMES_OF_TAG[_tag_id] = (*_NAMES_OF_TAG.get(_tag_id, ()), _name)


def names_of_tag(property_id: int) -> tuple[str, ...]:
    """The names under which a model may hold the property of a tag."""
    return _NAMES_OF_TAG.get(property_id, ())


_NAMES_OF_LID: dict[tuple[uuid.UUID, int], tuple[str, ...]] = {}
for _name, (_guid, _lid) in sorted(catalog.LID_IDS.items()):
    if _name not in catalog.TAG_IDS or _name == "Location":
        _key = (uuid.UUID(_guid), _lid)
        _NAMES_OF_LID[_key] = (*_NAMES_OF_LID.get(_key, ()), _name)


def names_of_lid(property_set: uuid.UUID, lid: int | str) -> tuple[str, ...]:
    """The names under which a model may hold a named property of a long id."""
    return _NAMES_OF_LID.get((property_set, lid), ()) if isinstance(lid, int) else ()


PS_PUBLIC_STRINGS = uuid.UUID("00020329-0000-0000-c000-000000000046")
PS_INTERNET_HEADERS = uuid.UUID("00020386-0000-0000-c000-000000000046")
PSETID_ATTACHMENT = uuid.UUID("96357f7f-59e1-47d0-99a7-46515c183b54")

#: The message classes whose ``Location`` is the named property of an appointment; any other item uses the tag.
CALENDAR_CLASSES = ("ipm.appointment", "ipm.schedule", "ipm.ole.class")
LOCATION_TAG = 0x3A0D


def _string_property(model_name: str, name: str) -> tuple[uuid.UUID, str]:
    # [MS-OXPROPS] property sets of the PidName properties
    if model_name.startswith("AttachmentMac"):
        return PSETID_ATTACHMENT, name
    if model_name in ("Keywords", "LocationUrl"):
        return PS_PUBLIC_STRINGS, name
    return PS_INTERNET_HEADERS, name.lower()  # as Outlook and Exchange store header names


#: model name -> (property set, name) of the properties that are named by a string
STRING_PROPERTIES: dict[str, tuple[uuid.UUID, str]] = {
    model_name: _string_property(model_name, name) for model_name, name in catalog.STRING_NAMES.items()
}
_STRING_MODEL_NAME: dict[tuple[uuid.UUID, str], str] = {
    (property_set, name.lower() if property_set == PS_INTERNET_HEADERS else name): model_name
    for model_name, (property_set, name) in STRING_PROPERTIES.items()
}


def string_model_name(property_set: uuid.UUID, name: int | str) -> str | None:
    """The model name of a property that is named by a string (``Keywords``), or None."""
    if not isinstance(name, str):
        return None
    # header names do not depend on case
    return _STRING_MODEL_NAME.get((property_set, name.lower() if property_set == PS_INTERNET_HEADERS else name))


def string_variants(model_name: str) -> tuple[tuple[uuid.UUID, str], ...]:
    """The named properties that hold a string-named one: its own set, or public strings, as DRIT.Mail for .NET writes."""
    if model_name not in STRING_PROPERTIES:
        return ()
    name = catalog.STRING_NAMES[model_name]
    found = [STRING_PROPERTIES[model_name], (PS_PUBLIC_STRINGS, name), (PS_PUBLIC_STRINGS, name.lower())]
    return tuple(dict.fromkeys(found))


def lid_name(property_set: uuid.UUID, lid: int | str) -> str | None:
    """The model name of a named property of a long id, such as ``AppointmentRecur`` (0x8216)."""
    return _LID_NAME.get((property_set, lid)) if isinstance(lid, int) else None


def tag_name(property_id: int) -> str | None:
    """The model name of a property tag (``0x0037`` is ``Subject``)."""
    return _TAG_NAME.get(property_id)


__all__ = ["lid_name", "tag_name"]

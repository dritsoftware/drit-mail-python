"""MAPI item models: messages, appointments, contacts, tasks and their recipients and attachments.

The models keep properties, ordering and ownership; reading and writing files is done by
:mod:`drit_mail.msg`, :mod:`drit_mail.pst` and :mod:`drit_mail.mailfile`.
"""

from __future__ import annotations

import copy
import uuid
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any, Generic, TypeVar, cast

from drit_mail.rtf import (
    RtfError,
    compress_rtf,
    decompress_rtf,
    html_to_text,
    rtf_to_html,
    rtf_to_text,
    text_to_rtf,
)

from .enums import (
    BodyFormatValues,
    Class,
    PropertyType,
    RecipientType,
    class_of_container_class,
    container_class_of,
)
from .headers import MailHeaderCollection
from .names import PS_PUBLIC_STRINGS
from .property import (
    MapiPropertyStore,
    NamedProperty,
    PropertyKey,
    PropertyReader,
    PropertyTag,
    PropertyWriter,
    TypedPropertyReaderWriter,
)

if TYPE_CHECKING:
    from drit_mail.calendar.recurrence import RecurrenceException, RecurrencePattern, TimeZoneDefinition


class _StoredProperty:
    def __init__(self, key: PropertyKey, default: Any = None) -> None:
        self.key = key
        self.default = default
        self.name = ""

    def __set_name__(self, owner: type[object], name: str) -> None:
        self.name = name

    def __get__(self, instance: MapiItem | None, owner: type[object] | None = None) -> Any:
        if instance is None:
            return self
        return instance.get_property(self.key, self.default)

    def __set__(self, instance: MapiItem, value: Any) -> None:
        instance.set_property(self.key, value)


def stored(key: PropertyKey | None = None, default: Any = None) -> _StoredProperty:
    return _StoredProperty(key or "", default)


class _BodyProperty(_StoredProperty):
    def __set__(self, instance: MapiItem, value: Any) -> None:
        instance.set_property(self.key, None if value is None else str(value))
        if isinstance(instance, MapiMessage) and instance.body_rtf is not None:
            instance.set_property("RtfInSync", False)


class _CategoriesProperty(_StoredProperty):
    """The categories of an item: the list of strings "Keywords" ([MS-OXCMSG] 2.2.1.17), which Outlook shows.

    ``categories`` and ``keywords`` are the same property. DRIT.Mail for .NET writes its ``Categories`` as long id
    0x9000; that is read when there are no keywords, and replaced when the categories are set.
    """

    def __get__(self, instance: MapiItem | None, owner: type[object] | None = None) -> Any:
        if instance is None:
            return self
        value = instance.get_property("Keywords")
        if value is None:
            value = instance.get_property(NamedProperty(PS_PUBLIC_STRINGS, 0x9000))
        if value is None:
            return None
        return [value] if isinstance(value, str) else list(value)

    def __set__(self, instance: MapiItem, value: Any) -> None:
        instance.delete_property(NamedProperty(PS_PUBLIC_STRINGS, 0x9000))
        if value is None:
            instance.delete_property("Keywords")
        else:
            # an empty list stays in the model; the writers leave the property out
            instance.set_property("Keywords", [value] if isinstance(value, str) else list(value))


class _HtmlBodyProperty(_StoredProperty):
    def __set__(self, instance: MapiItem, value: Any) -> None:
        if value is not None and isinstance(value, (bytes, bytearray, memoryview)):
            value = bytes(value).decode("utf-8")
        instance.set_property(self.key, None if value is None else str(value))
        if isinstance(instance, MapiMessage) and value is not None:
            if instance.body is None:
                instance.set_property("Body", html_to_text(str(value)))
            if instance.body_rtf is not None:
                instance.set_property("RtfInSync", False)


class _TransportHeadersProperty(_StoredProperty):
    """Assigning the header block also re-reads the parsed :attr:`MapiMessage.headers`."""

    def __set__(self, instance: MapiItem, value: Any) -> None:
        super().__set__(instance, value)
        if isinstance(instance, MapiMessage) and "_headers" in instance.__dict__:
            instance._headers = MailHeaderCollection.parse(value, instance._sync_headers)


class _BodyRtfProperty(_StoredProperty):
    def __set__(self, instance: MapiItem, value: Any) -> None:
        if value is None:
            instance.set_property(self.key, None)
            if isinstance(instance, MapiMessage):
                instance.set_property("RtfInSync", False)
            return
        if isinstance(value, str):
            value = compress_rtf(value if value.startswith("{\\rtf") else text_to_rtf(value))
        else:
            raw = bytes(value)
            if raw.startswith(b"{\\rtf"):
                value = compress_rtf(raw)
            else:
                # Validate at assignment time, while preserving the original
                # compressed bytes for byte-for-byte MSG/PST round trips.
                decompress_rtf(raw)
                value = raw
        instance.set_property(self.key, value)
        if isinstance(instance, MapiMessage):
            instance.synchronize_bodies(prefer="rtf")


TItem = TypeVar("TItem", bound="MapiItem")


class AbstractReadOnlyMapiItem:
    """Read facade shared by MAPI items."""

    _properties: MapiPropertyStore

    def __init__(self, properties: MapiPropertyStore | dict[PropertyKey, Any] | None = None, **values: Any) -> None:
        object.__setattr__(
            self,
            "_properties",
            properties if isinstance(properties, MapiPropertyStore) else MapiPropertyStore(properties),
        )
        for key, value in values.items():
            if not hasattr(type(self), key):
                raise TypeError(f"{type(self).__name__} has no property {key!r}")
            setattr(self, key, value)

    @property
    def properties(self) -> MapiPropertyStore:
        return self._properties

    @property
    def property_reader(self) -> PropertyReader:
        return PropertyReader(self._properties)

    def get_property(self, key: PropertyKey, default: Any = None) -> Any:
        """The value of a property. A name that is not a MAPI property also finds a custom (public strings) property."""
        return self._properties.get(self._stored_key(key), default)

    def has_property(self, key: PropertyKey) -> bool:
        return self._properties.has(self._stored_key(key))

    def _stored_key(self, key: PropertyKey) -> PropertyKey:
        # a custom property set by name is a named property of the public strings set in a file
        if isinstance(key, str) and not self._properties.has(key):
            custom = NamedProperty(PS_PUBLIC_STRINGS, key)
            if self._properties.has(custom):
                return custom
        return key

    def get_integer16(self, key: PropertyKey) -> int | None:
        value = self.get_property(key)
        return None if value is None else int(value)

    def get_integer32(self, key: PropertyKey) -> int | None:
        value = self.get_property(key)
        return None if value is None else int(value)

    def get_integer64(self, key: PropertyKey) -> int | None:
        value = self.get_property(key)
        return None if value is None else int(value)

    def get_boolean(self, key: PropertyKey) -> bool | None:
        value = self.get_property(key)
        return None if value is None else bool(value)

    def get_string(self, key: PropertyKey) -> str | None:
        value = self.get_property(key)
        return None if value is None else str(value)

    def get_binary(self, key: PropertyKey) -> bytes | None:
        value = self.get_property(key)
        return None if value is None else bytes(value)


class MapiItem(AbstractReadOnlyMapiItem, TypedPropertyReaderWriter):
    """Writable, property-backed base item."""

    display_name = stored("DisplayName")
    object_type = stored("ObjectType")
    record_key = stored("RecordKey")
    search_key = stored("SearchKey")
    entry_id = stored("EntryId")

    def __init__(self, properties: MapiPropertyStore | dict[PropertyKey, Any] | None = None, **values: Any) -> None:
        super().__init__(properties, **values)

    def get_boolean(self, key: PropertyKey) -> bool:
        return TypedPropertyReaderWriter.get_boolean(self, key)

    def get_integer16(self, key: PropertyKey) -> int:
        return TypedPropertyReaderWriter.get_integer16(self, key)

    def get_integer32(self, key: PropertyKey) -> int:
        return TypedPropertyReaderWriter.get_integer32(self, key)

    @property
    def property_writer(self) -> PropertyWriter:
        return PropertyWriter(self._properties)

    def set_property(self, key: PropertyKey, value: Any) -> None:
        self._properties.set(key, value)

    def delete_property(self, key: PropertyKey) -> bool:
        return self._properties.delete(key)

    def clear_properties(self) -> None:
        self._properties.clear()

    def clone(self: TItem) -> TItem:
        return copy.deepcopy(self)

    def from_item(self: TItem, source: AbstractReadOnlyMapiItem) -> None:
        self._properties = source.properties.clone()


class _OwnedCollection(Generic[TItem]):
    def __init__(self, item_type: type[TItem], values: Iterable[TItem] | None = None) -> None:
        self.item_type = item_type
        self._items: list[TItem] = []
        if values:
            self.extend(values)

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[TItem]:
        return iter(self._items)

    def __getitem__(self, index: int | slice) -> Any:
        return self._items[index]

    def __setitem__(self, index: int | slice, value: Any) -> None:
        values = list(value) if isinstance(index, slice) else [value]
        for item in values:
            self._check(item)
        if isinstance(index, slice):
            self._items[index] = values
        else:
            self._items[index] = values[0]

    def __delitem__(self, index: int | slice) -> None:
        del self._items[index]

    def insert(self, index: int, value: TItem) -> None:
        self._check(value)
        self._items.insert(index, value)

    def append(self, value: TItem) -> None:
        self.insert(len(self._items), value)

    def extend(self, values: Iterable[TItem]) -> None:
        for value in values:
            self.append(value)

    def remove(self, value: TItem) -> None:
        self._items.remove(value)

    def clear(self) -> None:
        self._items.clear()

    def _check(self, value: TItem) -> None:
        if not isinstance(value, self.item_type):
            raise TypeError(f"collection accepts {self.item_type.__name__}, not {type(value).__name__}")

    def add(self, value: TItem) -> TItem:
        self.append(value)
        return value

    def clone(self) -> _OwnedCollection[TItem]:
        constructor: Any = type(self)
        return cast(_OwnedCollection[TItem], constructor(copy.deepcopy(self._items)))

    count = property(lambda self: len(self))


class MapiAttachment(MapiItem):
    attach_size = stored("AttachSize")
    attach_tag = stored("AttachTag")
    attach_number = stored("AttachNumber")
    attach_data_binary = stored("AttachDataBinary")
    attach_method = stored("AttachMethod")
    attach_long_filename = stored("AttachLongFilename")
    attach_filename = stored("AttachFilename")
    attach_extension = stored("AttachExtension")
    attach_long_pathname = stored("AttachLongPathname")
    attach_pathname = stored("AttachPathname")
    display_name = stored("DisplayName")
    mime_tag = stored("AttachMimeTag")
    content_base = stored("AttachContentBase")
    attach_content_location = stored("AttachContentLocation")
    attach_content_id = stored("AttachContentId")
    attachment_flags = stored("AttachmentFlags")
    attachment_hidden = stored("AttachmentHidden")
    attachment_link_id = stored("AttachmentLinkId")
    rendering_position = stored("RenderingPosition")
    text_attachment_charset = stored("TextAttachmentCharset")
    attach_encoding = stored("AttachEncoding")
    attach_rendering = stored("AttachRendering")
    attach_transport_name = stored("AttachTransportName")
    attach_additional_information = stored("AttachAdditionalInformation")
    attach_mime_tag = stored("AttachMimeTag")
    attach_content_base = stored("AttachContentBase")
    attach_payload_class = stored("AttachPayloadClass")
    attach_payload_provider_guid_string = stored("AttachPayloadProviderGuidString")
    attachment_mac_content_type = stored("AttachmentMacContentType")
    attachment_mac_info = stored("AttachmentMacInfo")
    attachment_contact_photo = stored("AttachmentContactPhoto")

    @property
    def embedded_message(self) -> MapiMessage | None:
        if "_embedded_message_ref" in self.__dict__:
            return cast(MapiMessage | None, self.__dict__["_embedded_message_ref"])
        return cast(MapiMessage | None, self.get_property("EmbeddedMessage"))

    @embedded_message.setter
    def embedded_message(self, value: MapiMessage | None) -> None:
        object.__setattr__(self, "_embedded_message_ref", value)
        self.set_property("EmbeddedMessage", value)

    @property
    def is_embedded_message(self) -> bool:
        return self.embedded_message is not None or self.attach_method == 5

    @property
    def data(self) -> bytes | None:
        return cast("bytes | None", self.attach_data_binary)

    @data.setter
    def data(self, value: bytes | None) -> None:
        self.attach_data_binary = value

    @property
    def attach_data_object(self) -> bytes | None:
        """The bytes of an object attachment (attach method 6, OLE) as a PST holds them."""
        return cast("bytes | None", self.get_property(PropertyTag(0x3701, PropertyType.OBJECT)))


class AttachmentCollection(_OwnedCollection[MapiAttachment]):
    def __init__(self, values: Iterable[MapiAttachment] | None = None) -> None:
        super().__init__(MapiAttachment, values)


class MapiRecipient(MapiItem):
    address_type = stored("AddressType")
    display_name = stored("DisplayName")
    display_type = stored("DisplayType")
    email_address = stored("EmailAddress")
    entry_id = stored("EntryId")
    recipient_entry_id = stored("RecipientEntryId")
    recipient_type = stored("RecipientType")
    responsibility = stored("Responsibility")
    seven_bit_display_name = stored("7BitDisplayName")
    send_rich_info = stored("SendRichInfo")
    response_requested = stored("ResponseRequested")
    response_status = stored("ResponseStatus")
    recipient_flags = stored("RecipientFlags")
    recipient_track_status = stored("RecipientTrackStatus")
    recipient_track_status_time = stored("RecipientTrackStatusTime")
    recipient_proposed = stored("RecipientProposed")
    recipient_proposed_start_time = stored("RecipientProposedStartTime")
    recipient_proposed_end_time = stored("RecipientProposedEndTime")

    def __init__(
        self,
        email_address: str | None = None,
        display_name: str | None = None,
        recipient_type: int | RecipientType | None = None,
        properties: MapiPropertyStore | dict[PropertyKey, Any] | None = None,
        **values: Any,
    ) -> None:
        super().__init__(properties, **values)
        if email_address is not None:
            self.email_address = email_address
        if display_name is not None:
            self.display_name = display_name
        if recipient_type is not None:
            self.recipient_type = int(recipient_type)

    def update_search_key(self) -> bytes | None:
        """``ADDRTYPE:EMAIL`` in upper case and a closing NUL, as Outlook writes it; not changed while one part is missing."""
        if self.address_type and self.email_address:
            self.search_key = f"{self.address_type.upper()}:{self.email_address.upper()}\0".encode("ascii", "replace")
        return cast("bytes | None", self.search_key)


class RecipientCollection(_OwnedCollection[MapiRecipient]):
    def __init__(self, values: Iterable[MapiRecipient] | None = None) -> None:
        super().__init__(MapiRecipient, values)


def validate_message_class(value: str | None) -> None:
    """The rules of MS-OXCMSG 2.2.1.3 for a message class; ``ValueError`` when they are broken."""
    if not value or len(value) > 256:
        raise ValueError("a message class has 1 to 256 characters")
    if any(not 0x20 <= ord(char) <= 0x7F for char in value):
        raise ValueError("a message class uses only the ASCII characters 0x20 to 0x7F")
    if value.endswith("."):
        raise ValueError("a message class does not end with a period")


class MapiMessage(MapiItem):
    _recipients: RecipientCollection
    _attachments: AttachmentCollection
    _headers: MailHeaderCollection

    message_class = stored("MessageClass")
    message_codepage = stored("MessageCodepage")
    message_locale_id = stored("MessageLocaleId")
    message_flags = stored("MessageFlags")
    message_size = stored("MessageSize")
    message_status = stored("MessageStatus")
    subject_prefix = stored("SubjectPrefix")
    normalized_subject = stored("NormalizedSubject")
    subject = stored("Subject")
    body = _BodyProperty("Body")
    body_rtf = _BodyRtfProperty("BodyRtf")
    html_body = _HtmlBodyProperty("HtmlBody")
    rtf_in_sync = stored("RtfInSync")
    importance = stored("Importance")
    priority = stored("Priority")
    sensitivity = stored("Sensitivity")
    smart_no_attach = stored("SmartNoAttach")
    private = stored("Private")
    side_effects = stored("SideEffects")
    icon_index = stored("IconIndex")
    conversation_topic = stored("ConversationTopic")
    keywords = _CategoriesProperty("Keywords")
    common_start = stored("CommonStart")
    common_end = stored("CommonEnd")
    auto_forwarded = stored("AutoForwarded")
    auto_forward_comment = stored("AutoForwardComment")
    categories = _CategoriesProperty("Keywords")
    classification = stored("Classification")
    classification_description = stored("ClassificationDescription")
    classified = stored("Classified")
    internet_references = stored("InternetReferences")
    info_path_form_name = stored("InfoPathFormName")
    mime_skeleton = stored("MimeSkeleton")
    tnef_correlation_key = stored("TnefCorrelationKey")
    address_book_display_name_printable = stored("AddressBookDisplayNamePrintable")
    creator_entry_id = stored("CreatorEntryId")
    last_modifier_entry_id = stored("LastModifierEntryId")
    aging_dont_age_me = stored("AgingDontAgeMe")
    current_version = stored("CurrentVersion")
    current_version_name = stored("CurrentVersionName")
    alternate_recipient_allowed = stored("AlternateRecipientAllowed")
    responsibility = stored("Responsibility")
    rowid = stored("Rowid")
    has_named_properties = stored("HasNamedProperties")
    recipient_order = stored("RecipientOrder")
    content_base = stored("ContentBase")
    accept_language = stored("AcceptLanguage")
    purported_sender_domain = stored("PurportedSenderDomain")
    store_entry_id = stored("StoreEntryId")
    trust_sender = stored("TrustSender")
    message_recipients = stored("MessageRecipients")
    content_class = stored("ContentClass")
    local_commit_time = stored("LocalCommitTime")
    content_type = stored("ContentType")
    creator_name = stored("CreatorName")
    message_attachments = stored("MessageAttachments")
    read = stored("Read")
    recipient_display_name = stored("RecipientDisplayName")
    recipient_entry_id = stored("RecipientEntryId")
    companies = stored("Companies")
    creation_time = stored("CreationTime")
    last_modification_time = stored("LastModificationTime")
    size = stored("MessageSize")
    last_modifier_name = stored("LastModifierName")
    unread = stored("UnRead")
    message_locale_id = stored("MessageLocaleId")
    mileage = stored("Mileage")

    #: ``PidTagMessageStatus`` bits (MS-OXCMSG 2.2.1.8)
    _STATUS_IN_CONFLICT = 0x0800
    _STATUS_REMOTE_DOWNLOAD = 0x1000
    _STATUS_REMOTE_DELETE = 0x2000

    def _status_bit(self, bit: int) -> bool:
        return bool((self.message_status or 0) & bit)

    def _set_status_bit(self, bit: int, enabled: bool) -> None:
        status = self.message_status or 0
        self.message_status = (status | bit) if enabled else (status & ~bit)

    @property
    def is_conflict(self) -> bool:
        return self._status_bit(self._STATUS_IN_CONFLICT)

    @is_conflict.setter
    def is_conflict(self, value: bool) -> None:
        self._set_status_bit(self._STATUS_IN_CONFLICT, value)

    @property
    def mark_for_download(self) -> bool:
        return self._status_bit(self._STATUS_REMOTE_DOWNLOAD)

    @mark_for_download.setter
    def mark_for_download(self, value: bool) -> None:
        self._set_status_bit(self._STATUS_REMOTE_DOWNLOAD, value)

    @property
    def is_remote_deletion_marked(self) -> bool:
        return self._status_bit(self._STATUS_REMOTE_DELETE)

    @is_remote_deletion_marked.setter
    def is_remote_deletion_marked(self, value: bool) -> None:
        self._set_status_bit(self._STATUS_REMOTE_DELETE, value)

    @property
    def culture_name(self) -> str | None:
        """The culture of the message locale id as a language tag (``0x0409`` is ``en-US``); None when unknown."""
        import locale

        if self.message_locale_id is None:
            return None
        name = locale.windows_locale.get(int(self.message_locale_id))
        return name.replace("_", "-") if name else None

    @property
    def encoding(self) -> str | None:
        """The Python codec of the message code page (1250 is ``cp1250``); None when there is no code page or no such codec."""
        import codecs

        if self.codepage is None:
            return None
        try:
            return codecs.lookup(f"cp{int(self.codepage)}").name
        except LookupError:
            return None

    def set_message_class(self, value: str) -> None:
        """Set the message class after the checks of MS-OXCMSG 2.2.1.3: 1 to 256 ASCII characters (0x20 to 0x7F), no period at the end.

        Raises ``ValueError`` otherwise. (Assigning ``message_class`` does not check, so that what a file holds can be kept.)"""
        validate_message_class(value)
        self.message_class = value

    flags = stored("Flags")
    codepage = stored("Codepage")
    internet_codepage = stored("InternetCodepage")
    retention_expiration_date = stored("RetentionDate")
    sender_email_address = stored("SenderEmailAddress")
    sender_name = stored("SenderName")
    client_submit_time = stored("ClientSubmitTime")
    conversation_index_tracking = stored("ConversationIndexTracking")
    display_to = stored("DisplayTo")
    in_reply_to_id = stored("InReplyToId")
    internet_account_name = stored("InternetAccountName")
    internet_account_stamp = stored("InternetAccountStamp")
    received_by_address_type = stored("ReceivedByAddressType")
    received_by_email_address = stored("ReceivedByEmailAddress")
    received_by_name = stored("ReceivedByName")
    received_by_search_key = stored("ReceivedBySearchKey")
    received_representing_address_type = stored("ReceivedRepresentingAddressType")
    received_representing_email_address = stored("ReceivedRepresentingEmailAddress")
    received_representing_name = stored("ReceivedRepresentingName")
    received_representing_search_key = stored("ReceivedRepresentingSearchKey")
    sender_address_type = stored("SenderAddressType")
    sender_search_key = stored("SenderSearchKey")
    sent_representing_address_type = stored("SentRepresentingAddressType")
    sent_representing_search_key = stored("SentRepresentingSearchKey")
    sent_representing_entry_id = stored("SentRepresentingEntryId")
    originator_delivery_report_requested = stored("OriginatorDeliveryReportRequested")
    read_receipt_requested = stored("ReadReceiptRequested")
    sent_representing_name = stored("SentRepresentingName")
    sent_representing_email_address = stored("SentRepresentingEmailAddress")
    message_delivery_time = stored("MessageDeliveryTime")
    transport_message_headers = _TransportHeadersProperty("TransportMessageHeaders")

    def __init__(
        self,
        properties: (MapiPropertyStore | dict[PropertyKey, Any] | AbstractReadOnlyMapiItem | None) = None,
        recipients: Iterable[MapiRecipient] | None = None,
        attachments: Iterable[MapiAttachment] | None = None,
        **values: Any,
    ) -> None:
        if isinstance(properties, AbstractReadOnlyMapiItem):
            properties = properties.properties.as_dict()
        super().__init__(properties, **values)
        object.__setattr__(self, "_recipients", RecipientCollection(recipients))
        object.__setattr__(self, "_attachments", AttachmentCollection(attachments))
        object.__setattr__(self, "_headers", MailHeaderCollection(self._sync_headers))
        raw_headers = self.get_property("TransportMessageHeaders")
        if raw_headers:
            object.__setattr__(self, "_headers", MailHeaderCollection.parse(raw_headers, self._sync_headers))
        if self.body_rtf is not None and (self.body is None or self.html_body is None):
            self._fill_missing_bodies_from_rtf()

    def _fill_missing_bodies_from_rtf(self) -> None:
        """Derive the plain and HTML bodies that a loaded message does not have.

        A message that came from a file keeps every body it has: the plain text
        and the HTML of the file are what its writer meant, and the RTF text is
        only a fallback. An RTF body that cannot be decoded (a damaged stream, a
        construct this reader does not know) leaves the missing body empty; it
        must not make the whole message unreadable.
        """
        try:
            rtf = decompress_rtf(self.body_rtf)
        except RtfError:
            return
        if self.body is None:
            try:
                self._properties.set("Body", rtf_to_text(rtf))
            except RtfError:
                pass
        if self.html_body is None:
            try:
                self._properties.set("HtmlBody", rtf_to_html(rtf))
            except RtfError:
                pass

    @property
    def recipients(self) -> RecipientCollection:
        return self._recipients

    @property
    def attachments(self) -> AttachmentCollection:
        return self._attachments

    @property
    def headers(self) -> MailHeaderCollection:
        return self._headers

    @property
    def has_attachments(self) -> bool | None:
        if self.has_property("HasAttachments"):
            return cast(bool | None, self.get_property("HasAttachments"))
        return bool(self._attachments)

    @has_attachments.setter
    def has_attachments(self, value: bool | None) -> None:
        self.set_property("HasAttachments", value)

    @property
    def body_format(self) -> BodyFormatValues:
        if self.body_rtf is not None and self.rtf_in_sync is not False:
            return BodyFormatValues.RICH_TEXT_FORMAT
        if self.html_body is not None:
            return BodyFormatValues.HTML
        if self.body_rtf is not None:
            return BodyFormatValues.RICH_TEXT_FORMAT
        if self.body is not None:
            return BodyFormatValues.PLAIN_TEXT
        return BodyFormatValues.UNDEFINED

    @property
    def rtf_body(self) -> str | None:
        """Return the decompressed textual RTF body, if present."""
        if self.body_rtf is None:
            return None
        return rtf_to_text(decompress_rtf(self.body_rtf))

    @rtf_body.setter
    def rtf_body(self, value: str | bytes | None) -> None:
        self.body_rtf = value

    @property
    def rtf_compressed(self) -> bytes | None:
        """Return the PidTagRtfCompressed value without re-encoding it."""
        return None if self.body_rtf is None else bytes(self.body_rtf)

    @rtf_compressed.setter
    def rtf_compressed(self, value: bytes | None) -> None:
        self.body_rtf = value

    def synchronize_bodies(self, *, prefer: str = "rtf") -> None:
        """Synchronize plain/HTML fallback properties with a rich body.

        RTF is authoritative when present and ``prefer='rtf'``.  Existing
        plain/HTML values are retained when no RTF is available, while missing
        fallbacks are generated from the available representation.
        """
        if prefer not in {"rtf", "plain", "html"}:
            raise ValueError("prefer must be 'rtf', 'plain', or 'html'")
        if self.body_rtf is not None and prefer == "rtf":
            rtf = decompress_rtf(self.body_rtf)
            plain = rtf_to_text(rtf)
            self._properties.set("Body", plain)
            self._properties.set("HtmlBody", rtf_to_html(rtf))
            self._properties.set("RtfInSync", True)
            return
        if self.body is None and self.html_body is not None:
            self._properties.set("Body", html_to_text(self.html_body))
        if self.body is None and self.body_rtf is not None:
            self._properties.set("Body", rtf_to_text(decompress_rtf(self.body_rtf)))
        if self.html_body is None and self.body is not None:
            self._properties.set("HtmlBody", rtf_to_html(text_to_rtf(self.body)))
        if self.body_rtf is not None:
            self._properties.set("RtfInSync", False)

    def _sync_headers(self, value: str) -> None:
        self.set_property("TransportMessageHeaders", value)

    def clone(self) -> MapiMessage:
        result = type(self)(properties=self.properties.as_dict())
        result._recipients = cast(RecipientCollection, self._recipients.clone())
        result._attachments = cast(AttachmentCollection, self._attachments.clone())
        result._headers = self._headers.clone()
        result._headers._sync_callback = result._sync_headers
        return result

    def from_item(self, source: AbstractReadOnlyMapiItem) -> None:
        super().from_item(source)
        if isinstance(source, MapiMessage):
            self._recipients = cast(RecipientCollection, source._recipients.clone())
            self._attachments = cast(AttachmentCollection, source._attachments.clone())
            self._headers = source._headers.clone()
            self._headers._sync_callback = self._sync_headers

    def add_attachment(self, attachment: MapiAttachment) -> MapiAttachment:
        return self._attachments.add(attachment)

    def add_recipient(self, recipient: MapiRecipient) -> MapiRecipient:
        return self._recipients.add(recipient)


class MapiEmailMessage(MapiMessage):
    message_class_name = "IPM.Note"
    sender = stored("Sender")
    sent_representing = stored("SentRepresenting")
    received_by = stored("ReceivedBy")
    received_representing = stored("ReceivedRepresenting")
    original_sender = stored("OriginalSender")
    original_sent_representing = stored("OriginalSentRepresenting")
    to = stored("DisplayTo")
    cc = stored("DisplayCc")
    bcc = stored("DisplayBcc")
    conversation_id = stored("ConversationId")
    internet_message_id = stored("InternetMessageId")
    reply_recipient_names = stored("ReplyRecipientNames")
    delete_after_submit = stored("DeleteAfterSubmit")
    expiry_time = stored("ExpiryTime")
    recipient_reassignment_prohibited = stored("RecipientReassignmentProhibited")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.message_class is None:
            self.message_class = self.message_class_name


class _RecurringItem:
    """The recurrence of an appointment or a task, kept in the MS-OXOCAL form in its properties."""

    @property
    def recurrence_pattern(self) -> RecurrencePattern | None:
        return cast("RecurrencePattern | None", _get_recurrence_pattern(cast(MapiItem, self)))

    @property
    def recurrence_exceptions(self) -> list[RecurrenceException]:
        return _get_recurrence_exceptions(cast(MapiItem, self))

    @property
    def timezone_definition(self) -> TimeZoneDefinition | None:
        return cast("TimeZoneDefinition | None", _get_timezone_definition(cast(MapiItem, self)))

    def set_recurrence(
        self,
        pattern: RecurrencePattern,
        exceptions: Iterable[RecurrenceException] = (),
        timezone_definition: TimeZoneDefinition | None = None,
    ) -> None:
        """Store the recurrence: ``AppointmentRecur`` of an appointment, ``TaskRecurrence`` of a task."""
        _set_recurrence(cast(MapiItem, self), pattern, exceptions, timezone_definition)


class MapiAppointment(MapiMessage, _RecurringItem):
    message_class_name = "IPM.Appointment"
    start = stored("AppointmentStartWhole")
    end = stored("AppointmentEndWhole")
    start_utc = stored("AppointmentStartWhole")
    end_utc = stored("AppointmentEndWhole")
    location = stored("Location")
    appointment_unsendable_recipients = stored("AppointmentUnsendableRecipients")
    all_day_event = stored("AppointmentSubType")
    is_recurring = stored("IsRecurring")
    recurring = stored("Recurring")
    sequence = stored("AppointmentSequence")
    appointment_state_flags = stored("AppointmentStateFlags")
    # PidLidRecurrencePattern: the text Outlook shows for the series (``recurrence_pattern`` is the parsed one)
    recurrence_description = stored("RecurrencePattern")
    busy_status = stored("BusyStatus")
    response_status = stored("ResponseStatus")
    clip_start = stored("ClipStart")
    clip_end = stored("ClipEnd")
    recurrence_pattern_data = stored("AppointmentRecur")
    timezone_definition_data = stored("AppointmentTimeZoneDefinitionRecur")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.message_class == "IPM.Note":
            self.message_class = self.message_class_name


class MapiContact(MapiMessage):
    message_class_name = "IPM.Contact"
    nickname = stored("Nickname")
    generation = stored("Generation")
    display_name_prefix = stored("DisplayNamePrefix")
    surname = stored("Surname")
    middle_name = stored("MiddleName")
    given_name = stored("GivenName")
    billing_information = stored("BillingInformation")
    file_under = stored("FileUnder")
    postal_address_id = stored("PostalAddressId")
    home_address = stored("HomeAddress")
    work_address = stored("WorkAddress")
    other_address = stored("OtherAddress")
    postal_address = stored("PostalAddress")
    locality = stored("Locality")
    country = stored("Country")
    address_country_code = stored("AddressCountryCode")
    postal_code = stored("PostalCode")
    post_office_box = stored("PostOfficeBox")
    state_or_province = stored("StateOrProvince")
    street_address = stored("StreetAddress")
    work_address_city = stored("WorkAddressCity")
    work_address_country = stored("WorkAddressCountry")
    work_address_country_code = stored("WorkAddressCountryCode")
    work_address_post_office_box = stored("WorkAddressPostOfficeBox")
    work_address_postal_code = stored("WorkAddressPostalCode")
    work_address_state = stored("WorkAddressState")
    work_address_street = stored("WorkAddressStreet")
    home_address_city = stored("HomeAddressCity")
    home_address_country = stored("HomeAddressCountry")
    home_address_country_code = stored("HomeAddressCountryCode")
    home_address_post_office_box = stored("HomeAddressPostOfficeBox")
    home_address_postal_code = stored("HomeAddressPostalCode")
    home_address_state_or_province = stored("HomeAddressStateOrProvince")
    home_address_street = stored("HomeAddressStreet")
    other_address_city = stored("OtherAddressCity")
    other_address_country = stored("OtherAddressCountry")
    other_address_country_code = stored("OtherAddressCountryCode")
    other_address_post_office_box = stored("OtherAddressPostOfficeBox")
    other_address_postal_code = stored("OtherAddressPostalCode")
    other_address_state_or_province = stored("OtherAddressStateOrProvince")
    other_address_street = stored("OtherAddressStreet")
    account = stored("Account")
    assistant = stored("Assistant")
    assistant_telephone_number = stored("AssistantTelephoneNumber")
    birthday = stored("Birthday")
    business2_telephone_number = stored("Business2TelephoneNumber")
    business_fax_number = stored("BusinessFaxNumber")
    business_home_page = stored("BusinessHomePage")
    business_telephone_number = stored("BusinessTelephoneNumber")
    callback_telephone_number = stored("CallbackTelephoneNumber")
    car_telephone_number = stored("CarTelephoneNumber")
    company_main_telephone_number = stored("CompanyMainTelephoneNumber")
    company_name = stored("CompanyName")
    computer_network_name = stored("ComputerNetworkName")
    customer_id = stored("CustomerId")
    department_name = stored("DepartmentName")
    email1_address_type = stored("Email1AddressType")
    email1_display_name = stored("Email1DisplayName")
    email1_email_address = stored("Email1EmailAddress")
    email1_original_display_name = stored("Email1OriginalDisplayName")
    email2_address_type = stored("Email2AddressType")
    email2_display_name = stored("Email2DisplayName")
    email2_email_address = stored("Email2EmailAddress")
    email2_original_display_name = stored("Email2OriginalDisplayName")
    email3_address_type = stored("Email3AddressType")
    email3_display_name = stored("Email3DisplayName")
    email3_email_address = stored("Email3EmailAddress")
    email3_original_display_name = stored("Email3OriginalDisplayName")
    fax1_address_type = stored("Fax1AddressType")
    fax1_email_address = stored("Fax1EmailAddress")
    fax1_original_display_name = stored("Fax1OriginalDisplayName")
    fax2_address_type = stored("Fax2AddressType")
    fax2_email_address = stored("Fax2EmailAddress")
    fax2_original_display_name = stored("Fax2OriginalDisplayName")
    fax3_address_type = stored("Fax3AddressType")
    fax3_email_address = stored("Fax3EmailAddress")
    fax3_original_display_name = stored("Fax3OriginalDisplayName")
    free_busy_location = stored("FreeBusyLocation")
    ftp_site = stored("FtpSite")
    government_id_number = stored("GovernmentIdNumber")
    hobbies = stored("Hobbies")
    home2_telephone_number = stored("Home2TelephoneNumber")
    home_fax_number = stored("HomeFaxNumber")
    home_telephone_number = stored("HomeTelephoneNumber")
    # PidLidHtml (the web page of a contact); the name "Html" alone is the tag of the HTML body
    html = stored(NamedProperty(uuid.UUID("00062004-0000-0000-c000-000000000046"), 0x802B))
    initials = stored("Initials")
    instant_messaging_address = stored("InstantMessagingAddress")
    isdn_number = stored("IsdnNumber")
    language = stored("Language")
    location = stored("Location")
    manager_name = stored("ManagerName")
    mobile_telephone_number = stored("MobileTelephoneNumber")
    office_location = stored("OfficeLocation")
    organizational_id_number = stored("OrganizationalIdNumber")
    other_telephone_number = stored("OtherTelephoneNumber")
    pager_telephone_number = stored("PagerTelephoneNumber")
    personal_home_page = stored("PersonalHomePage")
    primary_fax_number = stored("PrimaryFaxNumber")
    primary_telephone_number = stored("PrimaryTelephoneNumber")
    profession = stored("Profession")
    radio_telephone_number = stored("RadioTelephoneNumber")
    referred_by_name = stored("ReferredByName")
    spouse_name = stored("SpouseName")
    telecommunications_device_for_deaf_telephone_number = stored("TelecommunicationsDeviceForDeafTelephoneNumber")
    telex_number = stored("TelexNumber")
    title = stored("Title")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.message_class == "IPM.Note":
            self.message_class = self.message_class_name


class MapiTask(MapiMessage, _RecurringItem):
    message_class_name = "IPM.Task"
    actual_work = stored("TaskActualEffort")
    estimated_work = stored("TaskEstimatedEffort")
    assignment_state = stored("TaskState")
    status = stored("TaskStatus")
    percent_complete = stored("PercentComplete")
    start_date = stored("TaskStartDate")
    due_date = stored("TaskDueDate")
    date_completed = stored("TaskDateCompleted")
    last_update = stored("TaskLastUpdate")
    acceptance_state = stored("TaskAcceptanceState")
    recurrence_pattern_data = stored("TaskRecurrence")
    task_f_recurring = stored("TaskFRecurring")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.message_class == "IPM.Note":
            self.message_class = self.message_class_name


def _recurrence_property(item: MapiItem) -> str:
    return "TaskRecurrence" if isinstance(item, MapiTask) else "AppointmentRecur"


def _appointment_structure(item: MapiItem) -> Any:
    """The parsed ``AppointmentRecur`` of an appointment, ``None`` when there is none."""
    raw = item.get_property("AppointmentRecur")
    if raw is None:
        return None
    from drit_mail.calendar.recurrence import AppointmentRecurrencePattern

    if isinstance(raw, AppointmentRecurrencePattern):
        return raw
    return AppointmentRecurrencePattern.from_bytes(raw)


def _get_recurrence_pattern(item: MapiItem) -> Any:
    from drit_mail.calendar.recurrence import RecurrencePattern

    if isinstance(item, MapiTask):
        raw = item.get_property("TaskRecurrence")
        if raw is None:
            return None
        return raw if isinstance(raw, RecurrencePattern) else RecurrencePattern.from_bytes(raw)
    structure = _appointment_structure(item)
    return None if structure is None else structure.pattern


def _set_recurrence(
    item: MapiItem,
    pattern: Any,
    exceptions: Iterable[Any] = (),
    timezone_definition: Any = None,
) -> None:
    """Store the recurrence in the MS-OXOCAL form: ``AppointmentRecur`` of an appointment, ``TaskRecurrence`` of a task."""
    from datetime import datetime

    from drit_mail.calendar.recurrence import (
        AppointmentRecurrencePattern,
        TimeZoneDefinition,
        _instance_dates,
        replace_pattern,
    )

    exceptions = list(exceptions)
    if isinstance(item, MapiTask):
        deleted, modified = _instance_dates(item_exception for item_exception in exceptions)
        item.set_property(
            "TaskRecurrence",
            replace_pattern(pattern, deleted_instance_dates=deleted, modified_instance_dates=modified).to_bytes(),
        )
    else:
        start, end = item.get_property("AppointmentStartWhole"), item.get_property("AppointmentEndWhole")
        structure = AppointmentRecurrencePattern.create(
            pattern,
            start if isinstance(start, datetime) else None,
            end if isinstance(end, datetime) else None,
            exceptions,
        )
        item.set_property("AppointmentRecur", structure.to_bytes())
        if timezone_definition is not None:
            if not isinstance(timezone_definition, TimeZoneDefinition):
                raise TypeError("timezone_definition must be a TimeZoneDefinition")
            item.set_property("AppointmentTimeZoneDefinitionRecur", timezone_definition.to_bytes())
    item.set_property("IsRecurring", True)


def _get_recurrence_exceptions(item: MapiItem) -> list[Any]:
    if isinstance(item, MapiTask):
        pattern = _get_recurrence_pattern(item)
        if pattern is None:
            return []
        from drit_mail.calendar.recurrence import RecurrenceException

        return [RecurrenceException(value, deleted=True) for value in pattern.deleted_instance_dates]
    structure = _appointment_structure(item)
    return [] if structure is None else structure.to_recurrence_exceptions()


def _get_timezone_definition(item: MapiItem) -> Any:
    raw = item.get_property("AppointmentTimeZoneDefinitionRecur")
    if raw is None:
        return None
    from drit_mail.calendar.recurrence import TimeZoneDefinition

    return TimeZoneDefinition.from_bytes(raw)


class MapiJournal(MapiMessage):
    message_class_name = "IPM.Activity"
    log_type = stored("LogType")
    log_type_desc = stored("LogTypeDesc")
    log_start = stored("LogStart")
    log_end = stored("LogEnd")
    log_duration = stored("LogDuration")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.message_class is None:
            self.message_class = self.message_class_name


class MapiReminder(MapiItem):
    reminder_set = stored("ReminderSet")
    reminder_override = stored("ReminderOverride")
    reminder_file_parameter = stored("ReminderFileParameter")
    reminder_time = stored("ReminderTime")
    reminder_next_time = stored("ReminderNextTime")
    reminder_signal_time = stored("ReminderSignalTime")


class MapiRss(MapiMessage):
    message_class_name = "IPM.Post.RSS"
    post_rss_channel_link = stored("PostRssChannelLink")
    post_rss_item_link = stored("PostRssItemLink")
    post_rss_item_guid = stored("PostRssItemGuid")
    post_rss_item_hash = stored("PostRssItemHash")


class MapiMeeting(MapiAppointment):
    appointment_sequence_time = stored("AppointmentSequenceTime")
    appointment_last_sequence = stored("AppointmentLastSequence")


class MapiMeetingRequest(MapiMeeting):
    pass


class MapiMeetingResponse(MapiMeeting):
    pass


class MapiMeetingCancellation(MapiMeeting):
    pass


class MapiMeetingForwardNotification(MapiMeeting):
    forward_notification_recipients = stored("ForwardNotificationRecipients")


class MapiFolder(MapiItem):
    display_name = stored("DisplayName")
    comment = stored("Comment")
    container_class = stored("ContainerClass")

    @property
    def folder_class(self) -> Class | None:
        """The kind of item the folder holds, from its container class (``IPF.Note`` is ``Class.MAIL``)."""
        return class_of_container_class(self.container_class)

    @folder_class.setter
    def folder_class(self, value: Class | None) -> None:
        self.container_class = container_class_of(value)

    content_count = stored("ContentCount")
    content_unread_count = stored("ContentUnreadCount")
    deleted_count_total = stored("DeletedCountTotal")
    associate_content_count = stored("AssociatedContentCount")
    folder_id = stored("FolderId")
    has_subfolders = stored("HasSubfolders")
    hidden = stored("AttributeHidden")
    type = stored("FolderType")
    parent_folder = stored("ParentFolder")


class MapiAddressBook(MapiItem):
    address_book_display_name_printable = stored("AddressBookDisplayNamePrintable")
    transmittable_display_name = stored("TransmittableDisplayName")
    address_type = stored("AddressType")
    email_address = stored("EmailAddress")
    display_type = stored("DisplayType")
    account = stored("Account")
    send_rich_info = stored("SendRichInfo")


class MapiDelegateInformation(MapiItem):
    delegate_user_entry_id = stored("DelegateUserEntryId")
    delegate_user_name = stored("DelegateUserName")
    message_class = stored("MessageClass")
    normalized_subject = stored("NormalizedSubject")
    schedule_info_delegator_wants_copy = stored("ScheduleInfoDelegatorWantsCopy")
    schedule_info_delegator_wants_info = stored("ScheduleInfoDelegatorWantsInfo")
    schedule_info_delegate_names = stored("ScheduleInfoDelegateNames")
    schedule_info_delegate_names_w = stored("ScheduleInfoDelegateNamesW")
    schedule_info_delegate_entry_ids = stored("ScheduleInfoDelegateEntryIds")
    delegate_flags = stored("DelegateFlags")
    schedule_info_dont_mail_delegates = stored("ScheduleInfoDontMailDelegates")
    free_busy_count_months = stored("FreeBusyCountMonths")
    schedule_info_auto_accept_appointments = stored("ScheduleInfoAutoAcceptAppointments")
    schedule_info_disallow_recurring_appts = stored("ScheduleInfoDisallowRecurringAppts")
    schedule_info_disallow_overlapping_appts = stored("ScheduleInfoDisallowOverlappingAppts")
    schedule_info_appointment_tombstone = stored("ScheduleInfoAppointmentTombstone")


class MapiExceptionAttachment(MapiAttachment):
    exception_start_time = stored("ExceptionStartTime")
    exception_end_time = stored("ExceptionEndTime")
    exception_replace_time = stored("ExceptionReplaceTime")


class MapiExceptionEmbeddedMessage(MapiMessage):
    """The message of a changed occurrence ([MS-OXOCAL] 2.2.10.2), the ``embedded_message`` of an exception attachment.

    Its replace time is the named property PidLidExceptionReplaceTime; the attachment that holds it has the tag of
    the same name (:class:`MapiExceptionAttachment`).
    """

    start = stored("AppointmentStartWhole")
    end = stored("AppointmentEndWhole")
    f_exceptional_body = stored("FExceptionalBody")
    f_invited = stored("FInvited")
    exception_replace_time = stored(NamedProperty(uuid.UUID("00062002-0000-0000-c000-000000000046"), 0x8228))


class StubMapiItem(MapiItem):
    """Empty model useful for tests and adapters that only need property storage."""


__all__ = [
    "AbstractReadOnlyMapiItem",
    "AttachmentCollection",
    "MapiAddressBook",
    "MapiAppointment",
    "MapiAttachment",
    "MapiContact",
    "MapiDelegateInformation",
    "MapiEmailMessage",
    "MapiExceptionAttachment",
    "MapiExceptionEmbeddedMessage",
    "MapiFolder",
    "MapiItem",
    "MapiJournal",
    "MapiMeeting",
    "MapiMeetingCancellation",
    "MapiMeetingForwardNotification",
    "MapiMeetingRequest",
    "MapiMeetingResponse",
    "MapiMessage",
    "MapiRecipient",
    "MapiReminder",
    "MapiRss",
    "MapiTask",
    "RecipientCollection",
    "StubMapiItem",
]

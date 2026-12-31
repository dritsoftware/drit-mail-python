"""MAPI enumerations; the values are the ones of the MAPI protocol."""

from __future__ import annotations

from enum import IntEnum, IntFlag


class AttachFlagValues(IntFlag):
    INVISIBLE_IN_HTML = 0x00000001
    INVISIBLE_IN_RTF = 0x00000002
    RENDERED_IN_BODY = 0x00000004


class AttachMethodValue(IntEnum):
    NONE = 0x00000000
    BY_VALUE = 0x00000001
    BY_REFERENCE = 0x00000002
    BY_REFERENCE_ONLY = 0x00000004
    EMBEDDED_MESSAGE = 0x00000005
    STORAGE = 0x00000006


class Class(IntEnum):
    APPOINTMENT = 0
    MEETING_REQUEST = 1
    MEETING_CANCELLATION = 2
    MEETING_RESPONSE_NEGATIVE = 3
    MEETING_RESPONSE_POSITIVE = 4
    MEETING_RESPONSE_TENTATIVE = 5
    CONTACT = 6
    DOCUMENT = 7
    JOURNAL = 8
    MAIL = 9
    NOTE = 10
    POST = 11
    REPORT = 12
    TASK = 13
    TASK_REQUEST = 14
    TASK_REQUEST_UPDATE = 15
    TASK_REQUEST_ACCEPT = 16
    TASK_REQUEST_DECLINE = 17
    CONTACT_RECIPIENT_CACHE = 18


#: The ``PidTagContainerClass`` of the folders that hold one kind of item.
CONTAINER_CLASSES: dict[Class, str] = {
    Class.APPOINTMENT: "IPF.Appointment",
    Class.CONTACT: "IPF.Contact",
    Class.MAIL: "IPF.Note",
    Class.JOURNAL: "IPF.Journal",
    Class.TASK: "IPF.Task",
    Class.NOTE: "IPF.StickyNote",
    Class.CONTACT_RECIPIENT_CACHE: "IPF.Contact.RecipientCache",
}


def container_class_of(kind: Class | None) -> str | None:
    """The container class text of a folder kind, or None when the kind has none."""
    return None if kind is None else CONTAINER_CLASSES.get(kind)


def class_of_container_class(name: str | None) -> Class | None:
    """The folder kind of a container class: an exact name or a sub-class (``IPF.Note.Custom``); the longest match wins."""
    if not name:
        return None
    best: Class | None = None
    best_length = -1
    for kind, key in CONTAINER_CLASSES.items():
        if len(name) == len(key):
            matches = name.lower() == key.lower()
        else:
            matches = len(name) > len(key) and name[len(key)] == "." and name.lower().startswith(key.lower())
        if matches and len(key) > best_length:
            best, best_length = kind, len(key)
    return best


class FolderType(IntEnum):
    ROOT = 0
    GENERIC = 1
    SEARCH = 2


class MessageFlagValues(IntFlag):
    READ = 0x00000001
    UNMODIFIED = 0x00000002
    SUBMITTED = 0x00000004
    UNSENT = 0x00000008
    HAS_ATTACH = 0x00000010
    FROM_ME = 0x00000020
    FAI = 0x00000040
    RESEND = 0x00000080
    NOTIFY_READ = 0x00000100
    NOTIFY_UNREAD = 0x00000200
    EVER_READ = 0x00000400
    INTERNET = 0x00002000
    UNTRUSTED = 0x00008000


class BusyStatus(IntEnum):
    FREE = 0x00000000
    TENTATIVE = 0x00000001
    BUSY = 0x00000002
    OUT_OF_OFFICE = 0x00000003
    WORKING_ELSEWHERE = 0x00000004


class ResponseStatus(IntEnum):
    NONE = 0x00000000
    ORGANIZED = 0x00000001
    TENTATIVE = 0x00000002
    ACCEPTED = 0x00000003
    DECLINED = 0x00000004
    NOT_RESPONDED = 0x00000005


class BusinessCardDisplayDefinitionImageAlignment(IntEnum):
    STRETCHED_TO_FIT = 0x00
    ALIGN_TOP_LEFT = 0x01
    ALIGN_TOP_CENTER = 0x02
    ALIGN_TOP_RIGHT = 0x03
    ALIGN_MIDDLE_LEFT = 0x04
    ALIGN_MIDDLE_CENTER = 0x05
    ALIGN_MIDDLE_RIGHT = 0x06
    ALIGN_BOTTOM_LEFT = 0x07
    ALIGN_BOTTOM_CENTER = 0x08
    ALIGN_BOTTOM_RIGHT = 0x09


class BusinessCardDisplayDefinitionTemplate(IntEnum):
    IMAGE_AREA_LEFT_ALIGNED = 0x00
    IMAGE_AREA_RIGHT_ALIGNED = 0x01
    IMAGE_AREA_TOP_ALIGNED = 0x02
    IMAGE_AREA_BOTTOM_ALIGNED = 0x03
    NO_IMAGE_AREA = 0x04
    IMAGE_AREA_AS_BACKGROUND = 0x05


class PostalAddressId(IntEnum):
    NO_ADDRESS = 0x00000000
    HOME_ADDRESS = 0x00000001
    WORK_ADDRESS = 0x00000002
    OTHER_ADDRESS = 0x00000003


class BodyFormatValues(IntEnum):
    UNDEFINED = 0
    PLAIN_TEXT = 1
    RICH_TEXT_FORMAT = 2
    HTML = 3
    CLEAR_SIGNED = 4


class FlagString(IntEnum):
    CALL = 0x00000001
    DO_NOT_FORWARD = 0x00000002
    FOLLOW_UP = 0x00000003
    FOR_YOUR_INFORMATION = 0x00000004
    FORWARD = 0x00000005
    NO_RESPONSE_NECESSARY = 0x00000006
    READ = 0x00000007
    REPLY = 0x00000008
    REPLY_TO_ALL = 0x00000009
    REVIEW = 0x0000000A


class FollowupIcon(IntEnum):
    PURPLE_FLAG = 0x00000001
    ORANGE_FLAG = 0x00000002
    GREEN_FLAG = 0x00000003
    YELLOW_FLAG = 0x00000004
    BLUE_FLAG = 0x00000005
    RED_FLAG = 0x00000006


class Importance(IntEnum):
    LOW = 0x00000000
    NORMAL = 0x00000001
    HIGH = 0x00000002


class Priority(IntEnum):
    NORMAL = 0x00000000
    URGENT = 0x00000001
    NOT_URGENT = 0xFFFFFFFF


class RecipientType(IntFlag):
    MESSAGE_ORIGINATOR = 0
    PRIMARY_RECIPIENT = 1
    CC_RECIPIENT = 2
    BCC_RECIPIENT = 3
    RESEND_DELIVER = 0x10000000
    RESEND_NOT_DELIVER = 0x80000000


class Sensitivity(IntEnum):
    NORMAL = 0x00000000
    PERSONAL = 0x00000001
    PRIVATE = 0x00000002
    CONFIDENTIAL = 0x00000003


class SideEffects(IntFlag):
    OPEN_TO_DELETE = 0
    COERCE_TO_INBOX = 0x00000010
    OPEN_TO_COPY = 0x00000020
    OPEN_TO_MOVE = 0x00000040
    OPEN_FOR_CTX_MENU = 0x00000100
    CANNOT_UNDO_DELETE = 0x00000400
    CANNOT_UNDO_COPY = 0x00000800
    CANNOT_UNDO_MOVE = 0x00001000
    HAS_SCRIPT = 0x00002000
    OPEN_TO_PERM_DELETE = 0x00004000


class TaskAcceptanceState(IntEnum):
    NOT_ASSIGNED = 0x00000000
    UNKNOWN = 0x00000001
    ACCEPTED = 0x00000002
    REJECTED = 0x00000003


class TaskState(IntEnum):
    NOT_ASSIGNED = 0x00000001
    ASSIGNEES_COPY_ASSIGNED = 0x00000002
    ASSIGNERS_COPY_ASSIGNED = 0x00000003
    ASSIGNERS_COPY_REJECTED = 0x00000004
    EMBEDDED_REJECTED_COPY = 0x00000000


class TaskStatus(IntEnum):
    NOT_STARTED = 0x00000000
    IN_PROGRESS = 0x00000001
    COMPLETED = 0x00000002
    WAITING_ON_SOMEONE_ELSE = 0x00000003
    DEFERRED = 0x00000004


class PropertyType(IntEnum):
    UNSPECIFIED = 0x0000
    NULL = 0x0001
    INTEGER16 = 0x0002
    INTEGER32 = 0x0003
    FLOATING32 = 0x0004
    FLOATING64 = 0x0005
    CURRENCY = 0x0006
    FLOATING_TIME = 0x0007
    ERROR_CODE = 0x000A
    BOOLEAN = 0x000B
    OBJECT = 0x000D
    INTEGER64 = 0x0014
    STRING = 0x001F
    STRING8 = 0x001E
    TIME = 0x0040
    GUID = 0x0048
    SERVER_ID = 0x00FB
    RESTRICTION = 0x00FD
    RULE_ACTION = 0x00FE
    BINARY = 0x0102
    MULTIPLE_INTEGER16 = 0x1002
    MULTIPLE_INTEGER32 = 0x1003
    MULTIPLE_FLOATING32 = 0x1004
    MULTIPLE_FLOATING64 = 0x1005
    MULTIPLE_CURRENCY = 0x1006
    MULTIPLE_FLOATING_TIME = 0x1007
    MULTIPLE_INTEGER64 = 0x1014
    MULTIPLE_STRING = 0x101F
    MULTIPLE_STRING8 = 0x101E
    MULTIPLE_TIME = 0x1040
    MULTIPLE_GUID = 0x1048
    MULTIPLE_BINARY = 0x1102


class AddressBookEntryIDType(IntEnum):
    LOCAL_MAIL_USER = 0x00000000
    DISTRIBUTION_LIST = 0x00000001
    BULLETIN_BOARD_OR_PUBLIC_FOLDER = 0x00000002
    AUTOMATED_MAILBOX = 0x00000003
    ORGANIZATIONAL_MAILBOX = 0x00000004
    PRIVATE_DISTRIBUTION_LIST = 0x00000005
    REMOTE_MAIL_USER = 0x00000006
    CONTAINER = 0x00000100
    TEMPLATE = 0x00000101
    ONE_OFF_USER = 0x00000102
    SEARCH = 0x00000200


__all__ = [
    name for name, value in globals().items() if isinstance(value, type) and issubclass(value, (IntEnum, IntFlag))
]

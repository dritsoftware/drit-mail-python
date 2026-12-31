"""The columns of the hierarchy table of the MS-PST sample."""

# (property id, type, offset in the row, size, existence bit) of the sample hierarchy table
HIERARCHY_COLUMNS = (
    (0x0E30, 0x0102, 20, 4, 6),  # PidTagReplItemid
    (0x0E33, 0x0014, 24, 8, 7),  # PidTagReplChangenum
    (0x0E34, 0x0102, 32, 4, 8),  # PidTagReplVersionHistory
    (0x0E38, 0x0003, 36, 4, 9),  # PidTagReplFlags
    (0x3001, 0x001F, 8, 4, 2),  # PidTagDisplayName
    (0x3602, 0x0003, 12, 4, 3),  # PidTagContentCount
    (0x3603, 0x0003, 16, 4, 4),  # PidTagContentUnreadCount
    (0x360A, 0x000B, 52, 1, 5),  # PidTagSubfolders
    (0x3613, 0x001F, 40, 4, 10),  # PidTagContainerClass
    (0x6635, 0x0003, 44, 4, 11),  # PidTagPstHiddenCount
    (0x6636, 0x0003, 48, 4, 12),  # PidTagPstHiddenUnread
    (0x67F2, 0x0003, 0, 4, 0),  # PidTagLtpRowId
    (0x67F3, 0x0003, 4, 4, 1),  # PidTagLtpRowVer
)

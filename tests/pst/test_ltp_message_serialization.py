import pytest

from drit_mail.pst._format import (
    FormatError,
    HeapId,
    LtpProperty,
    MultiBlockPropertyContext,
    SingleBlockPropertyContext,
)


def test_single_block_property_context_round_trip_and_mutation():
    context = SingleBlockPropertyContext(
        [
            LtpProperty(0x0037, 0x001F, b"subjct"),
            LtpProperty(0x1000, 0x0102, b"\x00\x01\x02\x03\x04\x05"),
        ]
    )
    encoded = context.to_bytes()
    restored = SingleBlockPropertyContext.from_bytes(encoded)
    assert restored.get(0x0037, 0x001F) == LtpProperty(0x0037, 0x001F, b"subjct")
    assert restored.get(0x1000, 0x0102) is not None
    assert restored.remove(0x0037, 0x001F)
    assert restored.get(0x0037, 0x001F) is None


def test_property_context_is_deterministic_and_rejects_multiblock_payloads():
    first = SingleBlockPropertyContext([LtpProperty(2, 3, b"123456"), LtpProperty(1, 3, b"abcdef")])
    second = SingleBlockPropertyContext([LtpProperty(1, 3, b"abcdef"), LtpProperty(2, 3, b"123456")])
    assert first.to_bytes() == second.to_bytes()
    with pytest.raises(FormatError):
        SingleBlockPropertyContext([LtpProperty(i, 3, b"123456") for i in range(1, 5)]).to_bytes()


def test_property_context_rejects_wrong_hn_shape():
    with pytest.raises(FormatError):
        SingleBlockPropertyContext.from_bytes(b"\0" * 63)


def test_multiblock_context_splits_and_restores_hn_blocks():
    properties = [LtpProperty(i, 3, bytes([i]) * 6) for i in range(1, 6)]
    context = MultiBlockPropertyContext(properties)
    blocks = context.to_blocks()
    assert len(blocks) == 3
    assert [HeapId(int.from_bytes(block[4:8], "little")).block_index for block in blocks] == [0, 1, 2]
    restored = MultiBlockPropertyContext.from_blocks(blocks)
    assert restored.values() == tuple(properties)


def test_multiblock_context_rejects_empty_block_sequence():
    with pytest.raises(FormatError):
        MultiBlockPropertyContext.from_blocks(())

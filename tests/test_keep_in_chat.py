import pytest

from whatsapp_e2ee.content import ContentKey, KeepInChat, decode
from whatsapp_e2ee.keep_in_chat import KeepInChatChange, decode_keep_in_chat, encode_keep_in_chat


@pytest.mark.parametrize(
    ("change", "wire_hex"),
    [
        (
            KeepInChatChange(ContentKey("1234@lid", False, "A1"), True, 1),
            "9a03160a100a0831323334406c696410001a02413110011801",
        ),
        (
            KeepInChatChange(ContentKey("12345@g.us", True, "B2", "5678@lid"), False, 1000),
            "9a03230a1c0a0a313233343540672e757310011a024232220835363738406c6964100218e807",
        ),
    ],
)
def test_keep_schema_vectors(change, wire_hex):
    wire = bytes.fromhex(wire_hex)
    assert encode_keep_in_chat(change) == wire
    assert decode_keep_in_chat(wire) == change
    decoded = decode(wire)
    assert decoded.kind == "keep_in_chat"
    assert decoded.control == KeepInChat(change.target, 1 if change.keep else 2, change.timestamp_ms)


def test_keep_requires_explicit_direction_and_one_business_root():
    with pytest.raises(ValueError, match="direction is missing"):
        decode_keep_in_chat(bytes.fromhex("9a03140a0e0a0831323334406c69641a02413110011801"))
    keep = encode_keep_in_chat(KeepInChatChange(ContentKey("1234@lid", False, "A1"), True, 1))
    with pytest.raises(ValueError, match="Unsupported keep protobuf fields"):
        decode_keep_in_chat(b"\x0a\x01x" + keep)

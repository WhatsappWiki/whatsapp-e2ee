"""Wire compatibility against synthetic data frozen before schema migration."""

import json
from pathlib import Path

import pytest
from google.protobuf import descriptor_pb2

from whatsapp_e2ee import content, payload
from whatsapp_e2ee.schema import message_pb2

_FIXTURES = Path(__file__).parent / "fixtures"
_CASES = json.loads((_FIXTURES / "pre_generated_chat_payloads.json").read_text())["cases"]


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case["message"])
def test_pre_migration_wire_roundtrip(case):
    codec = getattr(message_pb2, case["message"])
    raw = bytes.fromhex(case["wire_hex"])
    assert codec.FromString(raw).SerializeToString() == raw


def test_pre_migration_field_contracts_are_preserved():
    old = descriptor_pb2.FileDescriptorProto.FromString(
        (_FIXTURES / "pre_generated_chat_descriptor.bin").read_bytes())
    current = descriptor_pb2.FileDescriptorProto.FromString(message_pb2.DESCRIPTOR.serialized_pb)
    types = {message.name: message for message in current.message_type}
    for message in old.message_type:
        fields = {field.number: field for field in types[message.name].field}
        for field in message.field:
            assert fields[field.number] == field, (message.name, field.name)
    assert list(current.enum_type) == list(old.enum_type)
    assert payload.Message is message_pb2.Message


def test_template_and_native_flow_are_typed_and_unknown_fields_survive():
    value = message_pb2.Message()
    value.template_message.template_id = "synthetic-local-only"
    card = value.template_message.hydrated_template
    card.content_text = "Synthetic appointment"
    card.buttons.add(index=1).url_button.CopyFrom(
        message_pb2.HydratedURLButton(display_text="Details", url="https://example.com/"))
    # Unknown template metadata is retained; it is not fabricated as a known field.
    value.template_message.MergeFromString(bytes.fromhex("c23e06737475622d31"))
    raw = value.SerializeToString()
    assert payload.parse(raw).SerializeToString() == raw
    assert content.decode(raw).kind == "template_message"
    flow = message_pb2.Message()
    native = flow.view_once_message.message.interactive_message.native_flow_message
    native.buttons.add(name="cta_url", button_params_json='{"url":"https://example.com/"}')
    assert native.message_version == 1
    assert not native.HasField("message_version")
    assert message_pb2.Message.FromString(flow.SerializeToString()) == flow

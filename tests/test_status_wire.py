from dataclasses import replace

import pytest
from protocol_tree_node import JID, Codec, Node, TokenDictionary

from whatsapp_e2ee.packets import Packet
from whatsapp_e2ee.retry import parse_retry
from whatsapp_e2ee.stanza import attributes
from whatsapp_e2ee.status_wire import (
    STATUS_JID,
    acknowledge_missing_bypassed_status,
    acknowledge_status_receipt,
    audience_request,
    encode_audience_result,
    encode_status_frame,
    first_status_retry_receipt,
    forwarded_status_retry_receipt,
    read_audience,
    read_audience_policy,
    read_status_send,
    read_status_retry_send,
    status_node,
    status_retry_node,
)

_CODEC = Codec(TokenDictionary.bundled())
_CONTACT = JID("15551230001", "s.whatsapp.net")


def test_first_status_retry_carries_current_registration_without_keys():
    publisher = JID("900123", "lid")
    node = first_status_retry_receipt("POST", publisher, timestamp=1700000000,
                                     registration_id=0x12345678, error=1)
    decoded = _CODEC.read(encode_status_frame(_CODEC, node), preserve_wire=True)
    assert decoded.tag == "receipt"
    assert list(attributes(decoded).items()) == [
        ("to", STATUS_JID), ("id", "POST"), ("type", "retry"),
        ("participant", publisher), ("class", "status"),
    ]
    assert decoded._wire_layout.attrs[3][1].marker == 0xF7
    retry, registration = decoded.children
    assert retry.tag == "retry"
    assert list(attributes(retry).items()) == [
        ("v", "1"), ("count", "1"), ("id", "POST"), ("t", "1700000000"), ("error", "1"),
    ]
    assert registration == Node("registration", data=bytes.fromhex("12345678"))


def test_forwarded_primary_status_retry_uses_authenticated_viewer_and_native_defaults():
    publisher = JID("900123", "lid")
    viewer = JID("900124", "lid")
    outbound = first_status_retry_receipt("POST", publisher, timestamp=1700000000, registration_id=123, error=1)
    relay = forwarded_status_retry_receipt(outbound, viewer).raw_node
    retry, registration = relay.children
    without_defaults = replace(retry, attrs={"id": "POST", "t": "1700000000", "error": "1"})
    request = parse_retry(_CODEC.read(encode_status_frame(_CODEC, replace(relay, children=(without_defaults, registration)))))
    assert (request.id, request.sender.name, request.sender.device_id, request.count) == ("POST", str(viewer), 0, 1)
    assert (request.timestamp, request.registration_id, request.error, request.bundle) == (1700000000, 123, 1, None)
    assert attributes(acknowledge_status_receipt(relay)) == {
        "id": "POST", "to": STATUS_JID, "class": "receipt", "type": "retry", "participant": viewer,
    }
    overflow = replace(retry, attrs={**attributes(retry), "count": str(2 ** 31)})
    with pytest.raises(ValueError, match="retry count"):
        parse_retry(replace(relay, children=(overflow, registration)))
    with pytest.raises(ValueError, match="Status retry participant"):
        parse_retry(replace(relay, attrs={**attributes(relay), "participant": _CONTACT}))


def test_forwarded_status_retry_and_directed_reply_preserve_linked_device():
    viewer = JID('900124', 'lid', 8)
    retry = Node('receipt', {'from': STATUS_JID, 'type': 'retry', 'id': 'POST', 'class': 'status',
                             'participant': viewer}, children=(
        Node('retry', {'v': '1', 'count': '1', 'id': 'POST', 't': '1700000000'}),
        Node('registration', data=(123).to_bytes(4, 'big')),
    ))
    request = parse_retry(retry)
    assert request.sender.device_id == 8
    packet = Packet('15551230001@s.whatsapp.net', 8, 'msg', b'ciphertext')
    node = status_retry_node('POST', viewer, packet, 1, b'x' * 16, modern=False)
    assert str(read_status_retry_send(node)[0]) == str(viewer)
    with pytest.raises(ValueError, match='device does not match'):
        status_retry_node('POST', JID('900124', 'lid'), packet, 1, b'x' * 16, modern=False)


@pytest.mark.parametrize("tag", ("message", "status"))
def test_bypassed_status_ack_uses_original_class_and_has_no_children(tag):
    publisher = JID("900123", "lid")
    incoming = Node(tag, {"from": STATUS_JID, "id": "BYPASS", "type": "media", "participant": publisher})
    ack = _CODEC.read(_CODEC.write(acknowledge_missing_bypassed_status(incoming)))
    assert ack.tag == "ack" and ack.children is None
    assert list(attributes(ack).items()) == [
        ("id", "BYPASS"), ("to", STATUS_JID), ("class", tag), ("type", "media"),
        ("participant", publisher), ("error", "404"),
    ]


@pytest.mark.parametrize(("request_id", "marker"), (("123", 0xFB), ("12a", 0xFC)))
def test_audience_iq_result_uses_observed_id_encoding(request_id, marker):
    result = _CODEC.read(encode_audience_result(_CODEC, request_id), preserve_wire=True)
    id_layout = next(layout for key, layout in result._wire_layout.attrs if key.marker == 8)
    assert id_layout.marker == marker


@pytest.mark.parametrize(
    ("mode", "list_type", "recipients"),
    [
        ("contacts", "contacts", ()),
        ("allowlist", "whitelist", (_CONTACT,)),
        ("denylist", "blacklist", (_CONTACT,)),
        ("denylist", "blacklist", ()),
    ],
)
def test_status_audience_iq_has_the_corresponding_wire_list(mode, list_type, recipients):
    request = audience_request("REQ", recipients, mode=mode)
    listing = request.children[0].children[0]
    assert listing.attrs[0].value == list_type
    if mode == "contacts":
        assert listing.children is None
    decoded = _CODEC.read(_CODEC.write(request))
    assert read_audience_policy(decoded) == (mode, recipients)
    if mode == "allowlist":
        assert read_audience(decoded) == recipients
    else:
        with pytest.raises(ValueError, match="whitelist"):
            read_audience(decoded)


def test_status_audience_rejects_explicit_contacts_and_duplicate_exclusions():
    with pytest.raises(ValueError):
        audience_request("REQ", (_CONTACT,), mode="contacts")
    with pytest.raises(ValueError):
        audience_request("REQ", (_CONTACT, _CONTACT), mode="denylist")
    invalid_list = Node("list", {"type": "contacts"}, children=(Node("user", {"jid": _CONTACT}),))
    request = audience_request("REQ", (), mode="contacts")
    malformed = replace(request, children=(Node("privacy", children=(invalid_list,)),))
    with pytest.raises(ValueError):
        read_audience_policy(malformed)


@pytest.mark.parametrize("mode", ("contacts", "allowlist", "denylist"))
def test_status_publication_mode_does_not_change_sender_key_or_reporting(mode):
    group = str(STATUS_JID)
    member = JID("900123", "lid")
    node = status_node(
        "POST", 1700000000, "2:abcdefgh", (Packet(group, 0, "skmsg", b"ciphertext", group),),
        recipient_jids={}, roster_jids=(member,), reporting_token=b"r" * 16, audience_mode=mode,
    )
    assert node.children[0] == Node("meta", {"status_setting": mode})
    skmsg, targets, reporting = read_status_send(_CODEC.read(_CODEC.write(node)))
    assert skmsg.data == b"ciphertext"
    assert targets == {str(member): None}
    assert reporting.children[0].data == b"r" * 16
    invalid_meta = Node("meta", {"status_setting": "blacklist"})
    with pytest.raises(ValueError, match="audience mode"):
        read_status_send(replace(node, children=(invalid_meta, *node.children[1:])))

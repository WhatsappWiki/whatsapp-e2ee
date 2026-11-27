"""Raw-slice boundaries, explicit KDF inputs and three optional native oracles."""

import hmac
import json
import os
from pathlib import Path

import pytest

from whatsapp_e2ee.reporting import (
    ReportingUnsupported,
    derive_reporting_key,
    direct_image_reporting_token_v2,
    filter_reporting_content_v2,
    group_event_edit_reporting_token_v2,
    group_reporting_token_v2,
    reporting_token_v2,
)

SECRET = bytes(range(32))
PARAMS = {"id": "LOCAL-ID", "actor_base_jid": "1@lid", "chat_base_jid": "2@lid"}


def _varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def _binary(number, body):
    return _varint(number * 8 + 2) + _varint(len(body)) + body


def _integer(number, value):
    return _varint(number * 8) + _varint(value)


def _metadata(secret=SECRET):
    return _binary(35, _binary(3, secret))


def test_key_matches_independent_hmac_formulation_and_empty_salt_equivalence():
    info = b"LOCAL-ID1@lid2@lidReport Token"
    extracted = hmac.digest(b"", SECRET, "sha256")
    expected = hmac.digest(extracted, info + b"\x01", "sha256")
    assert derive_reporting_key(SECRET, **PARAMS) == expected
    assert extracted == hmac.digest(bytes(32), SECRET, "sha256")


@pytest.mark.parametrize("name", ["id", "actor_base_jid", "chat_base_jid"])
def test_each_explicit_identity_input_changes_key(name):
    changed = dict(PARAMS)
    changed[name] = "DIFFERENT-ID" if name == "id" else "3@lid"
    assert derive_reporting_key(SECRET, **changed) != derive_reporting_key(SECRET, **PARAMS)


def test_changed_secret_and_actor_chat_order_change_key():
    fresh = derive_reporting_key(SECRET, **PARAMS)
    assert derive_reporting_key(bytes([1]) * 32, **PARAMS) != fresh
    assert derive_reporting_key(SECRET, PARAMS["id"], "2@lid", "1@lid") != fresh


@pytest.mark.parametrize("mode", ["label", "counter", "salt", "stripped-domains"])
def test_wrong_parameter_models_produce_different_key(mode):
    identity = b"LOCAL-ID12" if mode == "stripped-domains" else b"LOCAL-ID1@lid2@lid"
    info = identity + (b"ReportToken" if mode == "label" else b"Report Token")
    salt = b"changed" if mode == "salt" else b""
    extracted = hmac.digest(salt, SECRET, "sha256")
    counter = b"\x00" if mode == "counter" else b"\x01"
    assert hmac.digest(extracted, info + counter, "sha256") != derive_reporting_key(SECRET, **PARAMS)


@pytest.mark.parametrize("secret", [None, b"", bytes(31), bytes(33), bytearray(32), True])
def test_only_explicit_bytes32_secret_is_supported(secret):
    with pytest.raises(ReportingUnsupported):
        derive_reporting_key(secret, **PARAMS)


@pytest.mark.parametrize("id", [None, "", "id\0tail", "中文", "x" * 1025])
def test_id_local_profile_rejection(id):
    with pytest.raises(ReportingUnsupported):
        derive_reporting_key(SECRET, **(PARAMS | {"id": id}))


@pytest.mark.parametrize(
    "jid",
    [None, "", "1", "@lid", "user@lid", "1:0@lid", "1.0:0@lid", "1@hosted.lid",
     "1@g.us", "1@LID", "1@lid\n", "1@c.us", "１@lid", "1\0@lid", "1" * 257 + "@lid"],
)
@pytest.mark.parametrize("name", ["actor_base_jid", "chat_base_jid"])
def test_explicit_base_jids_are_not_device_alias_or_account_inferences(name, jid):
    with pytest.raises(ReportingUnsupported):
        derive_reporting_key(SECRET, **(PARAMS | {name: jid}))


def test_base_pn_and_lid_are_explicit_distinct_inputs_and_id_is_not_fixed_hex():
    pn = derive_reporting_key(SECRET, "short-id", "12025550199@s.whatsapp.net", "15550000919@s.whatsapp.net")
    lid = derive_reporting_key(SECRET, "short-id", "1@lid", "2@lid")
    assert len(pn) == len(lid) == 32 and pn != lid


def test_metadata_is_excluded_but_current_secret_changes_token():
    content = _binary(1, b"text")
    first = content + _metadata(SECRET)
    second = content + _metadata(bytes([1]) * 32)
    assert filter_reporting_content_v2(first) == filter_reporting_content_v2(second) == content
    assert reporting_token_v2(first, **PARAMS) != reporting_token_v2(second, **PARAMS)
    key = derive_reporting_key(SECRET, **PARAMS)
    assert reporting_token_v2(first, **PARAMS) == hmac.digest(key, content, "sha256")[:16]


def test_extended_and_context_exclusions_retain_forward_score_and_flag():
    context = _integer(21, 1) + _integer(22, 1) + _integer(67, 0)
    raw = _binary(6, _binary(1, b"text") + _integer(10, 0) + _binary(17, context) + _integer(29, 0))
    expected = _binary(6, _binary(1, b"text") + _binary(17, _integer(21, 1) + _integer(22, 1)))
    assert filter_reporting_content_v2(raw) == expected


def test_primitive_nonminimal_bytes_survive_but_nested_key_and_length_rebuild():
    primitive = b"\xa8\x81\x00\x81\x00"
    context = primitive + _integer(67, 0)
    child = b"\x8a\x81\x00" + bytes([len(context) | 128, 0]) + context
    raw = b"\xb2\x00" + bytes([len(child) | 128, 0]) + child
    assert filter_reporting_content_v2(raw) == _binary(6, _binary(17, primitive))
    primitive_string = b"\x8a\x00\x81\x00x"
    assert filter_reporting_content_v2(primitive_string) == primitive_string


def test_field_sorting_is_stable_and_preserves_duplicates_without_proto_deduplication():
    raw = _binary(6, _binary(17, _integer(22, 1) + _integer(21, 1))
                  + _binary(1, b"first") + _binary(1, b"second"))
    expected = _binary(6, _binary(1, b"first") + _binary(1, b"second")
                       + _binary(17, _integer(21, 1) + _integer(22, 1)))
    assert filter_reporting_content_v2(raw) == expected
    a, b = _binary(1, b"A"), _binary(1, b"B")
    assert filter_reporting_content_v2(raw + a + b) == a + b + expected


def test_empty_filtered_child_drops_parent_according_to_original_dex():
    empty_context = _binary(17, _integer(67, 0))
    assert filter_reporting_content_v2(_binary(6, empty_context)) is None
    assert filter_reporting_content_v2(_binary(6, _integer(10, 0) + _integer(29, 0))) is None
    assert filter_reporting_content_v2(_binary(6, _binary(1, b"text") + empty_context)) == _binary(6, _binary(1, b"text"))
    assert filter_reporting_content_v2(_binary(6, b"")) is None
    assert filter_reporting_content_v2(_binary(1, b"")) == b"\x0a\x00"


@pytest.mark.parametrize("raw", [b"", _metadata()])
def test_empty_v2_content_has_no_automatic_other_version_fallback(raw):
    assert filter_reporting_content_v2(raw) is None
    with pytest.raises(ReportingUnsupported):
        reporting_token_v2(raw, **PARAMS)


@pytest.mark.parametrize(
    "metadata",
    [b"", _metadata(bytes(31)), _metadata(bytes(33)), _binary(35, b""),
     _metadata() + _metadata(), _binary(35, _binary(3, SECRET) + _binary(3, SECRET))],
)
def test_missing_duplicate_or_wrong_length_secret_cannot_fall_back_to_another_source(metadata):
    with pytest.raises(ReportingUnsupported):
        reporting_token_v2(_binary(1, b"text") + metadata, **PARAMS)


@pytest.mark.parametrize(
    "raw",
    [_binary(3, b"x"), _binary(6, _binary(30, b"x")), _integer(1, 0),
     _binary(6, _binary(2, b"x")), _binary(6, _binary(17, _integer(23, 0))),
     _binary(35, _binary(4, b"x")), _binary(35, _integer(3, 0)),
     _binary(6, _binary(10, b"x")), _binary(6, _binary(17, _binary(21, b"x")))],
)
def test_unknown_fields_and_known_fields_with_unknown_wire_shape_are_rejected(raw):
    with pytest.raises(ReportingUnsupported):
        filter_reporting_content_v2(raw)
    with pytest.raises(ReportingUnsupported):
        reporting_token_v2(raw, **PARAMS)


@pytest.mark.parametrize(
    "raw",
    [None, bytearray(), b"\x80", b"\x0a\x03x", b"\x0b", b"\x00", b"\x0d\x00",
     b"\x0a\xff\xff\xff\xff\x1f", b"\x08" + b"\xff" * 9 + b"\x02",
     b"\xff" * 5 + b"\x00", bytes(1048577)],
)
def test_malformed_and_over_budget_messages_fail_without_partial_output(raw):
    with pytest.raises(ReportingUnsupported):
        filter_reporting_content_v2(raw)


def test_field_count_budget_is_shared_across_nested_messages_and_metadata():
    assert filter_reporting_content_v2(_binary(1, b"") * 10_000) == _binary(1, b"") * 10_000
    with pytest.raises(ReportingUnsupported, match="field count"):
        filter_reporting_content_v2(_binary(6, _binary(1, b"") * 10_000))
    with pytest.raises(ReportingUnsupported, match="field count"):
        filter_reporting_content_v2(_binary(1, b"") * 9999 + _metadata())


_JPEG_REPORTING_FIELDS = (
    _binary(2, b"image/jpeg") + _binary(3, b"caption")
    + _binary(8, b"k" * 32) + _binary(11, b"/mms/image/test")
)


def test_direct_image_token_keeps_forward_markers_and_excludes_other_context():
    image_context = _integer(21, 1) + _integer(22, 1)
    dropped_context = _integer(25, 86400) + _integer(59, 0) + _integer(67, 0)
    excluded = _binary(1, b"uploaded URL") + _binary(16, b"inline thumbnail")
    raw = _binary(3, excluded + _JPEG_REPORTING_FIELDS
                  + _binary(17, image_context + dropped_context) + _integer(31, 0)) + _metadata()
    normalized = _binary(3, _JPEG_REPORTING_FIELDS + _binary(17, image_context))
    key = derive_reporting_key(SECRET, **PARAMS)
    assert direct_image_reporting_token_v2(raw, **PARAMS) == hmac.digest(key, normalized, "sha256")[:16]
    ordinary = _binary(3, excluded + _JPEG_REPORTING_FIELDS + _binary(17, dropped_context)) + _metadata()
    assert direct_image_reporting_token_v2(ordinary, **PARAMS) == hmac.digest(
        key, _binary(3, _JPEG_REPORTING_FIELDS), "sha256",
    )[:16]


@pytest.mark.parametrize("raw", [
    _binary(3, _JPEG_REPORTING_FIELDS + _integer(25, 1)) + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS + _integer(25, 0)) + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS + _binary(17, _integer(23, 0))) + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS + _binary(31, b"source")) + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS) + _binary(1, b"text") + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS),
    _binary(3, _JPEG_REPORTING_FIELDS) + _metadata() * 2,
    _binary(3, _JPEG_REPORTING_FIELDS.replace(b"image/jpeg", b"image/webp")) + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS + _binary(2, b"image/jpeg")) + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS + _binary(8, b"another")) + _metadata(),
    _binary(3, _JPEG_REPORTING_FIELDS + _binary(11, b"")) + _metadata(),
])
def test_direct_image_token_rejects_unsupported_or_ambiguous_payloads(raw):
    with pytest.raises(ReportingUnsupported):
        direct_image_reporting_token_v2(raw, **PARAMS)


@pytest.mark.parametrize("name", ["actor_base_jid", "chat_base_jid"])
def test_direct_image_token_requires_primary_lids(name):
    raw = _binary(3, _JPEG_REPORTING_FIELDS) + _metadata()
    with pytest.raises(ReportingUnsupported):
        direct_image_reporting_token_v2(raw, **(PARAMS | {name: "1@s.whatsapp.net"}))


def _fixtures(name):
    value = os.environ.get(name)
    if value is None:
        pytest.skip(f"{name} is required for this private native oracle")
    root = Path(value).resolve()
    assert root.is_dir(), f"Configured private fixture directory is missing: {name}"
    return root


def _native_params(identities):
    return {"id": identities["stanza_id"], "actor_base_jid": identities["actor_jid"],
            "chat_base_jid": identities["chat_jid"]}


def test_chosen_native_key_is_generated_before_reading_expected():
    root = _fixtures("WA_REPORTING_KDF_NATIVE_FIXTURES")
    source = json.loads((root / "inputs/chosen.json").read_text())
    fresh = derive_reporting_key(bytes.fromhex(source["secret32_hex"]), source["stanza_id"],
                                 source["actor_raw_jid"], source["chat_raw_jid"])
    expected = (root / "expected/native-derived-key.bin").read_bytes()
    assert len(fresh) == len(expected) == 32 and fresh == expected


@pytest.mark.parametrize("name,size,filtered_size", [("ordinary77", 77, 40), ("forward99", 99, 54)])
def test_native_v2_token_is_generated_before_reading_expected(name, size, filtered_size):
    root = _fixtures("WA_REPORTING_V2_NATIVE_FIXTURES")
    inputs = root / "inputs" / name
    serialized = (inputs / "plaintext.protobuf.bin").read_bytes()
    identities = json.loads((inputs / "identities.json").read_text())
    fresh = reporting_token_v2(serialized, **_native_params(identities))
    filtered = filter_reporting_content_v2(serialized)
    # Both source fixtures have metadata35.secret3 as their final 32 bytes.
    # This fixture-specific negative control is not a production secret reader.
    key = derive_reporting_key(serialized[-32:], **_native_params(identities))
    wrong_full_body = hmac.digest(key, serialized, "sha256")[:16]
    wrong_tail = hmac.digest(key, filtered, "sha256")[-16:]
    # The oracle is not read until all fresh generation above has completed.
    expected = (root / "expected" / name / "native-token.private.bin").read_bytes()
    assert len(serialized) == size and len(filtered) == filtered_size
    assert len(fresh) == len(expected) == 16 and fresh == expected
    assert wrong_full_body != expected
    assert wrong_tail != expected


def test_group_poll_token_uses_filtered_fields_and_full_group_identity():
    params = {"id": "POLL-ID", "actor_base_jid": "1@lid", "group_jid": "2@g.us"}
    title = _binary(2, b"question")
    options = _binary(3, _binary(1, b"first")) + _binary(3, _binary(1, b"second"))
    content = _binary(64, title + options)
    group_raw = _metadata() + _binary(64, title + options + _integer(4, 1))
    extracted = hmac.digest(b"", SECRET, "sha256")
    key = hmac.digest(extracted, b"POLL-ID1@lid2@g.usReport Token\x01", "sha256")
    expected = hmac.digest(key, content, "sha256")[:16]
    assert group_reporting_token_v2(group_raw, **params) == expected
    assert group_reporting_token_v2(
        _metadata() + _binary(64, title + options + _integer(4, 0)), **params,
    ) == expected
    assert group_reporting_token_v2(
        _metadata() + _binary(64, title + options + _integer(4, 0)
                              + _integer(6, 1) + _integer(7, 0)), **params,
    ) == expected
    with pytest.raises(ReportingUnsupported):
        group_reporting_token_v2(group_raw, **(params | {"actor_base_jid": "1:1@lid"}))
    with pytest.raises(ReportingUnsupported):
        group_reporting_token_v2(group_raw, **(params | {"group_jid": "2@lid"}))
    with pytest.raises(ReportingUnsupported):
        reporting_token_v2(group_raw, **PARAMS)
    with pytest.raises(ReportingUnsupported):
        group_reporting_token_v2(_metadata() + _binary(50, b"vote"), **params)


def test_group_web_poll_v1_uses_the_same_selection_rules_at_its_own_root():
    params = {"id": "POLL-ID", "actor_base_jid": "1@lid", "group_jid": "2@g.us"}
    text = _binary(2, b"question") + _binary(3, _binary(1, b"first"))
    raw = _metadata() + _binary(49, text + _integer(4, 0) + _integer(6, 1) + _integer(7, 0))
    extracted = hmac.digest(b"", SECRET, "sha256")
    key = hmac.digest(extracted, b"POLL-ID1@lid2@g.usReport Token\x01", "sha256")
    assert group_reporting_token_v2(raw, poll_field=49, **params) == hmac.digest(
        key, _binary(49, text), "sha256",
    )[:16]
    with pytest.raises(ReportingUnsupported):
        group_reporting_token_v2(raw, **params)
    with pytest.raises(ReportingUnsupported):
        group_reporting_token_v2(raw + _binary(64, text), poll_field=49, **params)


def test_official_group_poll_tokens_are_generated_from_inputs_only():
    root = _fixtures("WA_GROUP_REPORTING_NATIVE_FIXTURES")
    entries = json.loads((root / "inputs/index.json").read_text())
    for name in ("m15-create-1", "m15-peer-creation-1"):
        raw = (root / "inputs" / name / "business.pb").read_bytes()
        fresh = group_reporting_token_v2(raw, **entries[name])
        expected = (root / "expected" / name / "reporting-token.bin").read_bytes()
        assert len(fresh) == len(expected) == 16 and fresh == expected


def test_event_edit_group_token_uses_inner_protocol_and_edit_stanza_id():
    params = {"id": "EDIT-ID", "actor_base_jid": "1@lid", "group_jid": "2@g.us"}
    key = _binary(1, _binary(3, b"ORIGINAL-ID"))
    kind = _integer(2, 14)
    timestamp = _integer(15, 123456)
    event = _binary(14, _binary(75, _binary(3, b"updated title")))
    clear = _binary(12, key + kind + event + timestamp) + _metadata()
    extracted = hmac.digest(b"", SECRET, "sha256")
    derived = hmac.digest(extracted, b"EDIT-ID1@lid2@g.usReport Token\x01", "sha256")
    expected = hmac.digest(derived, _binary(12, key + kind + timestamp), "sha256")[:16]
    assert group_event_edit_reporting_token_v2(clear, **params) == expected
    assert group_event_edit_reporting_token_v2(clear, **(params | {"id": "ORIGINAL-ID"})) != expected
    with pytest.raises(ReportingUnsupported):
        group_event_edit_reporting_token_v2(_binary(82, b"encrypted") + _metadata(), **params)
    with pytest.raises(ReportingUnsupported):
        group_event_edit_reporting_token_v2(
            _binary(12, key + kind + _binary(14, _binary(1, b"text")) + timestamp) + _metadata(), **params,
        )


def test_official_group_event_edit_token_is_generated_from_inner_plaintext():
    root = _fixtures("WA_GROUP_REPORTING_NATIVE_FIXTURES")
    name = "m16-edit-1"
    entries = json.loads((root / "inputs/index.json").read_text())
    clear = (root / "inputs" / name / "business.pb").read_bytes()
    fresh = group_event_edit_reporting_token_v2(clear, **entries[name])
    expected = (root / "expected" / name / "reporting-token.bin").read_bytes()
    assert len(fresh) == len(expected) == 16 and fresh == expected

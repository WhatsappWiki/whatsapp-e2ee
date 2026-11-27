"""Outer attributes for observed ordinary group poll and event messages."""

import re

from protocol_tree_node import Node

from whatsapp_e2ee.stanza import attributes

POLL_CREATION = "poll-creation"
POLL_VOTE = "poll-vote"
POLL_EDIT = "poll-edit"
EVENT_CREATION = "event-creation"
EVENT_EDIT = "event-edit"
EVENT_RESPONSE = "event-response"
REACTION = "reaction"
REACTION_REMOVE = "reaction-remove"
_PROFILES = {
    POLL_CREATION: ("poll", {"polltype": "creation"}),
    POLL_VOTE: ("poll", {"polltype": "vote", "content_type": "add_on"}),
    POLL_EDIT: ("poll", {"polltype": "edit"}),
    EVENT_CREATION: ("event", {"event_type": "creation"}),
    EVENT_EDIT: ("event", {"event_type": "edit"}),
    EVENT_RESPONSE: ("event", {"event_type": "response", "content_type": "add_on"}),
    REACTION: ("reaction", {"content_type": "add_on"}),
    REACTION_REMOVE: ("reaction", {"content_type": "add_on"}),
}
_PHASH = re.compile(r"2:[A-Za-z0-9+/]{8}\Z", re.ASCII)
INTERACTION_TYPES = frozenset(kind for kind, _ in _PROFILES.values())
HIDE_DECRYPT_FAILURE = frozenset((POLL_VOTE, POLL_EDIT, EVENT_EDIT, EVENT_RESPONSE, REACTION, REACTION_REMOVE))
REPORTING_PROFILES = frozenset((POLL_CREATION, POLL_EDIT, EVENT_EDIT))


def interaction_type(profile):
    return _PROFILES[profile][0]


def interaction_edit(profile):
    if profile in (POLL_EDIT, EVENT_EDIT):
        return {"edit": "1"}
    return {"edit": "7"} if profile == REACTION_REMOVE else {}


def interaction_metadata(profile, *, relayed=False, companion=False):
    _, fields = _PROFILES[profile]
    if relayed and profile == POLL_CREATION:
        fields = {"contenttype": "text", **fields}
    if companion and profile in (POLL_VOTE, EVENT_RESPONSE):
        fields = {name: value for name, value in fields.items() if name != "content_type"}
    return Node("meta", fields)


def interaction_profile(node, *, relayed=False, companion=False):
    kind = attributes(node).get("type")
    if kind not in INTERACTION_TYPES:
        return None
    meta = [child for child in node.children or () if child.tag == "meta"]
    if len(meta) != 1 or meta[0].data is not None or meta[0].children is not None:
        raise ValueError("Missing or ambiguous group interaction metadata")
    for profile, (message_kind, _) in _PROFILES.items():
        if profile in (REACTION, REACTION_REMOVE) and attributes(node).get("edit") != interaction_edit(profile).get("edit"):
            continue
        if message_kind == kind and meta[0] in (
            interaction_metadata(profile, relayed=relayed),
            interaction_metadata(profile, relayed=relayed, companion=companion),
        ):
            return profile
    raise ValueError("Unsupported group interaction metadata")


def validate_interaction_send(node):
    profile = interaction_profile(node)
    if profile is None:
        return None
    a = attributes(node)
    edit = interaction_edit(profile)
    if (node.data is not None or tuple(a) != ("to", "type", "id", "phash", "addressing_mode", *edit)
            or any(a[key] != value for key, value in edit.items())
            or a["addressing_mode"] != "lid" or not isinstance(a["phash"], str) or not _PHASH.fullmatch(a["phash"])):
        raise ValueError("Invalid ordinary group interaction envelope")
    names = tuple(c.tag for c in node.children)
    required = ("meta", "reporting", "enc") if profile in REPORTING_PROFILES else ("meta", "enc")
    if names not in (required, (*required, "participants")):
        raise ValueError("Invalid group interaction child order")
    if profile in REPORTING_PROFILES:
        reporting = node.children[1]
        if reporting.attrs or reporting.data is not None or len(reporting.children or ()) != 1:
            raise ValueError("Invalid group interaction reporting container")
        token, = reporting.children
        if (token.tag != "reporting_token" or attributes(token) != {"v": "2"}
                or token.children is not None or len(token.data or b"") != 16):
            raise ValueError("Invalid group interaction reporting token")
    enc = node.children[len(required) - 1]
    enc_attributes = {"v": "2", "type": "skmsg"}
    if profile in HIDE_DECRYPT_FAILURE:
        enc_attributes["decrypt-fail"] = "hide"
    if tuple((a.name, a.value) for a in enc.attrs) != tuple(enc_attributes.items()):
        raise ValueError("Invalid group interaction ciphertext attributes")
    return profile


__all__ = [
    "EVENT_CREATION", "EVENT_EDIT", "EVENT_RESPONSE", "HIDE_DECRYPT_FAILURE", "INTERACTION_TYPES", "POLL_CREATION", "POLL_EDIT", "POLL_VOTE",
    "REACTION", "REACTION_REMOVE",
    "REPORTING_PROFILES", "interaction_edit", "interaction_metadata", "interaction_profile", "interaction_type",
    "validate_interaction_send",
]

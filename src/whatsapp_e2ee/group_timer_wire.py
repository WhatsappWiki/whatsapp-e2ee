"""Ordered ordinary-group disappearing-message setting nodes."""

import re
from dataclasses import dataclass

from protocol_tree_node import Node

from whatsapp_e2ee.stanza import attributes, parse_jid

DISAPPEARING_DURATIONS = (0, 86400, 604800, 7776000)
GROUP_TIMER_TAGS = ("ephemeral", "not_ephemeral")


@dataclass(frozen=True)
class GroupTimer:
    duration: int
    setting_timestamp: int | None = None


def group_timer_action(duration):
    if type(duration) is not int or duration not in DISAPPEARING_DURATIONS:
        raise ValueError("Unsupported disappearing-message duration")
    if duration:
        return Node("ephemeral", {"expiration": str(duration), "trigger": "1"})
    return Node("not_ephemeral")


def read_group_timer_action(node):
    a = attributes(node)
    if node.data is not None or node.children is not None:
        raise ValueError("Invalid group timer action content")
    if node.tag == "ephemeral" and tuple(a) == ("expiration", "trigger") and a["trigger"] == "1":
        for duration in DISAPPEARING_DURATIONS[1:]:
            if str(duration) == a["expiration"]:
                return duration
    if node.tag == "not_ephemeral" and not a:
        return 0
    raise ValueError("Invalid group timer action")


def group_timer_request(group, id, duration):
    return Node("iq", {"id": id, "xmlns": "w:g2", "type": "set", "to": parse_jid(group)},
                children=(group_timer_action(duration),))


def read_group_timer_result(node, group, id, duration):
    if (
        node.tag != "iq"
        or attributes(node) != {"from": parse_jid(group), "type": "result", "id": id}
        or node.data is not None
        or len(node.children or ()) != 1
        or read_group_timer_action(node.children[0]) != duration
    ):
        raise ValueError("Group timer IQ did not confirm this setting")


def read_group_timer_notification(node):
    a = attributes(node)
    if (
        node.tag != "notification" or a.get("type") != "w:gp2"
        or node.data is not None or len(node.children or ()) != 1
        or not isinstance(a.get("t"), str) or not re.fullmatch(r"[0-9]{1,16}", a["t"])
        or parse_jid(a.get("from")).server != "g.us"
        or parse_jid(a.get("participant")).server != "lid"
    ):
        raise ValueError("Invalid group timer notification")
    return GroupTimer(read_group_timer_action(node.children[0]), int(a["t"]))


__all__ = [
    "DISAPPEARING_DURATIONS", "GROUP_TIMER_TAGS", "GroupTimer", "group_timer_action",
    "group_timer_request", "read_group_timer_action", "read_group_timer_notification",
    "read_group_timer_result",
]

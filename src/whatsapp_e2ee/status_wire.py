"""Observed personal Status wire layouts."""

import re
from dataclasses import replace

from protocol_tree_node import JID, Node
from protocol_tree_node.layout import TokenLayout

from whatsapp_e2ee.retry import parse_retry, retry_receipt
from whatsapp_e2ee.stanza import attributes, one, parse_jid

STATUS_JID = JID("status", "broadcast")
SERVER = JID(None, "s.whatsapp.net")
_PHASH = re.compile(r"2:[A-Za-z0-9+/]{8}\Z", re.ASCII)
_MEDIA_KINDS = ("image", "video")
_AUDIENCE_TYPES = {"contacts": "contacts", "allowlist": "whitelist", "denylist": "blacklist"}
_AUDIENCE_MODES = {list_type: mode for mode, list_type in _AUDIENCE_TYPES.items()}


def is_status_address(value):
    return str(value) == str(STATUS_JID)


def primary(value, domain):
    address = parse_jid(value)
    if address.server != domain or not address.user or address.device or address.integrator is not None:
        raise ValueError("Expected a primary Status user address")
    return JID(address.user, domain)


def status_pairwise_scope(node):
    meta = one(node, "meta")
    scope = attributes(meta).get("session_scope") if meta is not None else None
    if scope not in (None, "default", "status"):
        raise ValueError("Unknown Status pairwise session scope")
    return int(scope == "status")


def audience_request(id, recipients, *, mode="allowlist"):
    if not isinstance(mode, str) or mode not in _AUDIENCE_TYPES:
        raise ValueError("Unsupported Status audience mode")
    viewers = tuple(primary(viewer, "s.whatsapp.net") for viewer in recipients)
    if (mode == "contacts" and viewers) or len(viewers) != len(set(viewers)) or len(viewers) > 256:
        raise ValueError("Invalid Status audience")
    users = None if mode == "contacts" else tuple(Node("user", {"jid": viewer}) for viewer in viewers)
    return Node("iq", {"id": id, "xmlns": "status", "type": "set", "to": SERVER}, children=(
        Node("privacy", children=(
            Node("list", {"type": _AUDIENCE_TYPES[mode]}, children=users),
        )),
    ))


def read_audience_policy(node):
    a = attributes(node)
    if (node.tag != "iq" or node.data is not None or tuple(a) != ("id", "xmlns", "type", "to")
            or (a["xmlns"], a["type"], a["to"]) != ("status", "set", SERVER)
            or len(node.children or ()) != 1):
        raise ValueError("Invalid Status audience IQ")
    privacy, = node.children
    if privacy.tag != "privacy" or privacy.attrs or privacy.data is not None or len(privacy.children or ()) != 1:
        raise ValueError("Invalid Status audience privacy node")
    listing, = privacy.children
    list_type = attributes(listing).get("type")
    mode = _AUDIENCE_MODES.get(list_type) if isinstance(list_type, str) else None
    if (listing.tag != "list" or listing.data is not None or mode is None or len(listing.attrs) != 1
            or len(listing.children or ()) > 256 or (mode == "contacts" and listing.children)):
        raise ValueError("Invalid Status audience list")
    viewers = []
    for user in listing.children or ():
        if user.tag != "user" or len(user.attrs) != 1 or user.data is not None or user.children is not None:
            raise ValueError("Invalid Status whitelist entry")
        viewers.append(primary(attributes(user).get("jid"), "s.whatsapp.net"))
    if len(viewers) != len(set(viewers)):
        raise ValueError("Duplicate Status whitelist entry")
    return mode, tuple(viewers)


def read_audience(node):
    mode, viewers = read_audience_policy(node)
    if mode != "allowlist":
        raise ValueError("Only the explicit Status whitelist is supported by this reader")
    return viewers


def _write_layout(codec, node, overrides, *, broadcast_from=False):
    typed = codec.read(codec.write(node), preserve_wire=True)
    layout = typed._wire_layout
    def layout_value(attr, value):
        if attr.name in overrides:
            return overrides[attr.name]
        if broadcast_from and attr.name == "from" and is_status_address(attr.value):
            return replace(value, user=TokenLayout(252))
        return value

    ordered = tuple((name, layout_value(a, value))
                    for a, (name, value) in zip(typed.attrs, layout.attrs, strict=True))
    return codec.write(replace(typed, _wire_layout=replace(layout, attrs=ordered)), preserve_wire=True)


def encode_audience_result(codec, id):
    # Official results for the observed three-digit IDs use packed hex.
    id_layout = TokenLayout(251 if re.fullmatch(r"[0-9]{3}", id) else 252)
    return _write_layout(codec, Node("iq", {"from": SERVER, "type": "result", "id": id}), {"id": id_layout})


def encode_status_ack(codec, id, count, timestamp, *, edit=None):
    if edit not in (None, 7, "7"):
        raise ValueError("Unsupported Status ACK edit")
    return _write_layout(codec, Node("ack", {"from": STATUS_JID, "class": "status",
                                               **({"edit": "7"} if edit is not None else {}), "id": id,
                                               "count": str(count), "t": str(timestamp)}),
                         {"t": TokenLayout(252)}, broadcast_from=True)


def _status_cipher(kind, ciphertext, media_kind=None):
    if kind not in ("msg", "pkmsg", "skmsg") or not isinstance(ciphertext, bytes) or not ciphertext:
        raise ValueError("Invalid encrypted Status body")
    return Node("enc", {"type": kind, **({"mediatype": media_kind} if media_kind else {}), "v": "2"},
                data=ciphertext)


def status_node(id, timestamp_seconds, phash, packets, *, recipient_jids, roster_jids=(),
                reporting_token=None, edit=None, media_kind=None, audience_mode="allowlist", session_scope=0):
    if edit not in (None, 7, "7"):
        raise ValueError("Unsupported Status operation")
    if not isinstance(audience_mode, str) or audience_mode not in _AUDIENCE_TYPES:
        raise ValueError("Unsupported Status audience mode")
    revoke = edit is not None
    if session_scope not in (0, 1) or revoke and session_scope:
        raise ValueError("Invalid pairwise session scope for this Status operation")
    if media_kind is not None and (revoke or media_kind not in _MEDIA_KINDS):
        raise ValueError("Invalid Status media kind for this operation")
    if revoke and reporting_token is not None:
        raise ValueError("Status revocation does not carry a reporting token")
    if not revoke and (not isinstance(reporting_token, bytes) or len(reporting_token) != 16):
        raise ValueError("Expected a current Status Reporting v2 token")
    skmsg, viewers = None, []
    for packet in packets:
        wire = _status_cipher(packet.kind, packet.ciphertext, media_kind)
        if packet.kind == "skmsg":
            if skmsg is not None or packet.group != str(STATUS_JID) or packet.recipient != str(STATUS_JID):
                raise ValueError("Wrong Status SenderKey destination")
            skmsg = wire
        else:
            if revoke:
                raise ValueError("Observed Status revocation uses cached SenderKey distribution")
            address = parse_jid(recipient_jids[packet.recipient, packet.device])
            if address.server != "lid" or address.device != packet.device:
                raise ValueError("Wrong Status distribution address")
            viewers.append(Node("to", {"jid": JID(address.user, "lid", address.device, flags=1)}, children=(wire,)))
    viewers.extend(Node("to", {"jid": primary(address, "lid")}) for address in roster_jids)
    if skmsg is None or not viewers:
        raise ValueError("Status requires the ciphertext and an explicit distribution snapshot")
    children = (skmsg, Node("participants", children=tuple(viewers)))
    if not revoke:
        meta = {"status_setting": audience_mode}
        if session_scope and any(viewer.children for viewer in viewers):
            meta["session_scope"] = "status"
        children = (Node("meta", meta), *children,
                    Node("reporting", children=(Node("reporting_token", {"v": "2"}, data=reporting_token),)))
    node = Node("status", {"to": STATUS_JID, "id": id, "t": str(timestamp_seconds), "phash": phash,
                           **({"edit": "7"} if revoke else {}), "type": "media" if media_kind else "text"},
                children=children)
    read_status_send(node)
    return node


def read_status_send(node):
    a = attributes(node)
    revoke = a.get("edit") == "7"
    keys = ("to", "id", "t", "phash", "edit", "type") if revoke else ("to", "id", "t", "phash", "type")
    if (node.tag != "status" or tuple(a) != keys or a["to"] != STATUS_JID
            or a["type"] not in (("text",) if revoke else ("text", "media"))
            or node.data is not None or not isinstance(a["t"], str)
            or not re.fullmatch(r"[0-9]{1,12}", a["t"]) or not isinstance(a["phash"], str)
            or not _PHASH.fullmatch(a["phash"])):
        raise ValueError("Invalid personal Status envelope")
    child_tags = ("enc", "participants") if revoke else ("meta", "enc", "participants", "reporting")
    if tuple(c.tag for c in node.children or ()) != child_tags:
        raise ValueError("Invalid personal Status child layout")
    if revoke:
        skmsg, participants = node.children
        reporting = None
    else:
        meta, skmsg, participants, reporting = node.children
        mode = attributes(meta).get("status_setting")
        scope = status_pairwise_scope(node)
        expected = {"status_setting": mode, **({"session_scope": "status"} if scope else {})}
        if (not isinstance(mode, str) or mode not in _AUDIENCE_TYPES
                or meta != Node("meta", expected)):
            raise ValueError("Invalid Status audience mode")
    if participants.attrs or participants.data is not None:
        raise ValueError("Invalid Status audience mode or device list")
    media_kind = attributes(skmsg).get("mediatype")
    if ((a["type"] == "media" and media_kind not in _MEDIA_KINDS)
            or (a["type"] == "text" and media_kind is not None)
            or not skmsg.data or skmsg != _status_cipher("skmsg", skmsg.data, media_kind)):
        raise ValueError("Missing Status SenderKey ciphertext")
    targets = {}
    for row in participants.children or ():
        if (row.tag != "to" or len(row.attrs) != 1 or row.data is not None
                or len(row.children or ()) > 1):
            raise ValueError("Invalid Status distribution entry")
        address = parse_jid(attributes(row).get("jid"))
        if address.server != "lid" or not address.user or address.integrator is not None or str(address) in targets:
            raise ValueError("Invalid Status distribution address")
        if row.children is None:
            targets[str(primary(address, "lid"))] = None
            continue
        if revoke or not row.children:
            raise ValueError("Invalid Status distribution payload")
        distribution, = row.children
        k = attributes(distribution).get("type")
        if (distribution.tag != "enc" or k not in ("msg", "pkmsg")
                or distribution != _status_cipher(k, distribution.data, media_kind)):
            raise ValueError("Invalid Status distribution packet")
        targets[str(address)] = distribution
    if not targets or len(targets) > 256:
        raise ValueError("Invalid Status target count")
    if revoke:
        return skmsg, targets, None
    if reporting.attrs or reporting.data is not None or len(reporting.children or ()) != 1:
        raise ValueError("Invalid Status reporting node")
    token, = reporting.children
    if token != Node("reporting_token", {"v": "2"}, data=token.data) or len(token.data or b"") != 16:
        raise ValueError("Invalid Status Reporting v2 token")
    return skmsg, targets, reporting


def read_web_status_send(node):
    """Read the message-envelope layout used by a linked Web publisher."""
    attrs = attributes(node)
    if (node.tag != "message" or node.data is not None or set(attrs) != {"id", "to", "type"}
            or attrs["to"] != STATUS_JID or attrs["type"] not in ("text", "media")):
        raise ValueError("Invalid Web Status envelope")
    parts = node.children or ()
    tags = tuple(part.tag for part in parts)
    if tags not in (("enc", "participants", "reporting"), ("enc", "participants", "device-identity", "reporting")):
        raise ValueError("Invalid Web Status child layout")
    skmsg, participants = parts[:2]
    reporting = parts[-1]
    media = attributes(skmsg).get("mediatype")
    if (attrs["type"] == "media" and media not in _MEDIA_KINDS) or (attrs["type"] == "text" and media is not None):
        raise ValueError("Invalid Web Status media type")

    def check_cipher(enc, kinds):
        fields = attributes(enc)
        kind = fields.get("type")
        if (kind not in kinds or enc.children is not None or fields != attributes(_status_cipher(kind, enc.data, media))):
            raise ValueError("Invalid Web Status ciphertext")
        return kind

    check_cipher(skmsg, {"skmsg"})
    if participants.attrs or participants.data is not None:
        raise ValueError("Invalid Web Status participants")
    targets = {}
    uses_prekey = False
    for row in participants.children or ():
        if row.tag != "to" or len(row.attrs) != 1 or row.data is not None or len(row.children or ()) != 1:
            raise ValueError("Invalid Web Status distribution entry")
        address = str(primary(attributes(row).get("jid"), "lid"))
        if address in targets:
            raise ValueError("Duplicate Web Status recipient")
        enc, = row.children
        if enc.tag != "enc":
            raise ValueError("Invalid Web Status distribution packet")
        uses_prekey |= check_cipher(enc, {"pkmsg", "msg"}) == "pkmsg"
        targets[address] = enc
    if not 1 <= len(targets) <= 256:
        raise ValueError("Invalid Web Status recipient count")
    identity = parts[2] if tags[2] == "device-identity" else None
    if (uses_prekey != (identity is not None)
            or identity is not None and (not identity.data or identity.attrs or identity.children is not None)):
        raise ValueError("Invalid Web Status device identity")
    token = one(reporting, "reporting_token")
    if (reporting.attrs or reporting.data is not None or len(reporting.children or ()) != 1 or token is None
            or token != Node("reporting_token", {"v": "2"}, data=token.data) or len(token.data or b"") != 16):
        raise ValueError("Invalid Web Status reporting token")
    return skmsg, targets, reporting


def encode_status_frame(codec, node):
    # Fresh builders supply typed LID flags for F7. Decoding first would
    # normalize a primary LID to a plain JID and change its wire marker.
    if is_status_address(attributes(node).get("from")):
        return _write_layout(codec, node, {}, broadcast_from=True)
    return codec.write(node)


def status_retry_node(id, viewer, packet, count, reporting_token, *, modern, media_kind=None, session_scope=0,
                      audience_mode=None, device_identity=()):
    if packet.group or type(count) is not int:
        raise ValueError("Status retry requires an individual ciphertext")
    peer = _status_receipt_peer(viewer)
    if packet.device != peer.device:
        raise ValueError("Status retry device does not match its participant")
    target = JID(peer.user, peer.server, peer.device, flags=1)
    message_type = "media" if media_kind else "text"
    media = {"mediatype": media_kind} if media_kind else {}
    if modern:
        tag = "status"
        outer = {"to": STATUS_JID, "id": id, "participant": target, "type": message_type}
        encrypted = {"type": packet.kind, **media, "count": str(count), "v": "2"}
    else:
        tag = "message"
        outer = {"to": STATUS_JID, "type": message_type, "id": id, "participant": target}
        encrypted = {"v": "2", "type": packet.kind, "count": str(count), **media}
    reporting = Node("reporting", children=(Node("reporting_token", {"v": "2"}, data=reporting_token),))
    if session_scope not in (0, 1):
        raise ValueError("Invalid directed Status pairwise session scope")
    enc = Node("enc", encrypted, data=packet.ciphertext)
    children = (reporting, enc, *device_identity)
    meta_fields = {}
    if audience_mode is not None:
        meta_fields["status_setting"] = audience_mode
    if session_scope:
        meta_fields["session_scope"] = "status"
    if meta_fields:
        meta = Node("meta", meta_fields)
        children = (meta, *children) if modern or audience_mode is not None else (*children, meta)
    node = Node(tag, outer, children=children)
    read_status_retry_send(node)
    return node


def read_status_retry_send(node):
    a = attributes(node)
    meta = one(node, "meta")
    if meta is not None:
        fields = attributes(meta)
        if (not fields or set(fields) - {"status_setting", "session_scope"} or meta.data is not None
                or meta.children is not None or "status_setting" in fields and fields["status_setting"] not in _AUDIENCE_TYPES
                or "session_scope" in fields and fields["session_scope"] != "status"):
            raise ValueError("Invalid directed Status metadata")
    identity = one(node, "device-identity")
    children = tuple(child for child in node.children or () if child not in (meta, identity))
    if (node.tag not in ("message", "status") or node.data is not None or a.get("to") != STATUS_JID
            or set(a) != {"id", "to", "participant", "type"} or not a["id"]
            or len(children) != 2 or {child.tag for child in children} != {"enc", "reporting"}):
        raise ValueError("Invalid directed Status envelope")
    viewer = _status_receipt_peer(a["participant"])
    enc, reporting = (one(node, tag, required=True) for tag in ("enc", "reporting"))
    e = attributes(enc)
    if identity is not None and (node.tag != "message" or e.get("type") != "pkmsg" or not identity.data
                                 or identity.attrs or identity.children is not None):
        raise ValueError("Invalid Status retry device identity")
    media = e.get("mediatype")
    if (not enc.data or e.get("v") != "2" or e.get("type") not in ("msg", "pkmsg")
            or e.get("count") not in ("1", "2", "3", "4")
            or set(e) != ({"v", "type", "count", "mediatype"} if media is not None else {"v", "type", "count"})
            or not (a["type"] == "text" and media is None or a["type"] == "media" and media in _MEDIA_KINDS)):
        raise ValueError("Invalid directed Status ciphertext")
    tokens = reporting.children or ()
    if (reporting.attrs or reporting.data is not None or len(tokens) != 1
            or tokens[0] != Node("reporting_token", {"v": "2"}, data=tokens[0].data)
            or len(tokens[0].data or b"") != 16):
        raise ValueError("Invalid directed Status reporting token")
    return viewer, int(e["count"]), enc, reporting


def status_reaction_node(id, packets, *, recipient_jids):
    """Build the observed Status add-on fanout with pairwise ciphertext."""
    targets = []
    for packet in packets:
        if packet.group:
            raise ValueError("Status reactions do not carry SenderKey ciphertext")
        targets.append(Node("to", {"jid": recipient_jids[packet.recipient, packet.device]}, children=(
            Node("enc", {"type": packet.kind, "decrypt-fail": "hide", "v": "2"}, data=packet.ciphertext),
        )))
    node = Node("status", {"to": STATUS_JID, "id": id, "type": "reaction"}, children=(
        Node("meta", {"content_type": "add_on"}), Node("participants", children=tuple(targets)),
    ))
    read_status_reaction(node)
    return node


def read_status_reaction(node):
    a = attributes(node)
    if (node.tag != "status" or tuple(a) != ("to", "id", "type")
            or a["to"] != STATUS_JID or a["type"] != "reaction" or node.data is not None
            or not isinstance(a["id"], str) or not a["id"]
            or len(node.children or ()) != 2):
        raise ValueError("Invalid Status reaction envelope")
    meta, fanout = node.children
    if (meta != Node("meta", {"content_type": "add_on"}) or fanout.tag != "participants"
            or fanout.attrs or fanout.data is not None or not 1 <= len(fanout.children or ()) <= 256):
        raise ValueError("Invalid Status reaction fanout")
    targets = {}
    for target in fanout.children:
        a = attributes(target)
        if (target.tag != "to" or tuple(a) != ("jid",) or target.data is not None
                or len(target.children or ()) != 1):
            raise ValueError("Invalid Status reaction recipient")
        jid = parse_jid(a["jid"])
        if jid.server != "lid" or not jid.user or jid.integrator is not None or str(jid) in targets:
            raise ValueError("Invalid or duplicate Status reaction device")
        packet, = target.children
        k = attributes(packet).get("type")
        if (k not in ("msg", "pkmsg") or not packet.data or
                packet != Node("enc", {"type": k, "decrypt-fail": "hide", "v": "2"}, data=packet.data)):
            raise ValueError("Invalid pairwise Status reaction ciphertext")
        targets[str(jid)] = packet
    return targets


def _status_receipt_peer(value):
    address = parse_jid(value)
    if address.server != "lid" or not address.user or address.integrator is not None:
        raise ValueError("Invalid Status receipt participant")
    return address


def status_receipt(id, publisher, *, viewed=False):
    author = _status_receipt_peer(publisher)
    if not viewed or author.device:
        author = JID(author.user, "lid", author.device, flags=1)
    else:
        author = primary(author, "lid")
    return Node("receipt", {"to": STATUS_JID, "id": id,
                            **({"type": "read"} if viewed else {}), "participant": author, "class": "status"})


def first_status_retry_receipt(id, publisher, *, timestamp, registration_id, error):
    """Build the initial retry for a personal Status from a primary LID."""
    return status_retry_receipt(id, publisher, timestamp=timestamp, registration_id=registration_id,
                                count=1, error=error)


def status_retry_receipt(id, publisher, *, timestamp, registration_id, count, error, bundle=None, padding=None):
    """Build an ordinary personal Status retry from a primary device."""
    if count == 1 and bundle is not None:
        raise ValueError("An initial Status retry cannot include prekeys")
    if bundle is not None and (bundle.device_id or bundle.kyber_pre_key is not None):
        raise ValueError("Primary Status retries use the classic prekey bundle")
    if padding is not None and (bundle is None or not isinstance(padding, bytes) or len(padding) != 1635):
        raise ValueError("Invalid Status retry padding")
    author = parse_jid(publisher)
    if author.server != "lid" or not author.user or author.integrator is not None:
        raise ValueError("Invalid Status retry publisher")
    retry = retry_receipt(id, STATUS_JID, count=count, timestamp=timestamp,
                          registration_id=registration_id, error=error, bundle=bundle,
                          participant=JID(author.user, "lid", author.device, flags=1))
    children = retry.children if padding is None else (*retry.children, Node("padding", data=padding))
    return Node("receipt", {**attributes(retry), "class": "status"}, children=children)


def acknowledge_status_receipt(node):
    a = attributes(node)
    receipt_type = a.get("type")
    peer = _status_receipt_peer(a["participant"])
    return Node("ack", {"id": a["id"], "to": STATUS_JID, "class": "receipt",
                        **({"type": receipt_type} if receipt_type in ("read", "retry") else {}),
                        "participant": peer if peer.device else primary(peer, "lid")})


def acknowledge_missing_bypassed_status(node):
    a = attributes(node)
    if node.tag not in ("message", "status") or not is_status_address(a.get("from")):
        raise ValueError("Expected a Status delivery")
    fields = {"id": a["id"], "to": STATUS_JID, "class": node.tag}
    if a.get("type") is not None:
        fields["type"] = a["type"]
    fields["participant"] = parse_jid(a["participant"])
    fields["error"] = "404"
    return Node("ack", fields)


def status_receipt_result(id, publisher, *, viewed=False, retry=False):
    author = _status_receipt_peer(publisher)
    receipt_type = "retry" if retry else "read" if viewed else None
    return Node("ack", {"from": STATUS_JID, "class": "receipt",
                        **({"type": receipt_type} if receipt_type else {}), "id": id,
                        "participant": JID(author.user, "lid", author.device, flags=1)})


def forwarded_status_receipt(id, viewer, timestamp, *, viewer_phone=None, viewed=False):
    address = primary(viewer, "lid")
    if viewed != (viewer_phone is not None):
        raise ValueError("Only the observed view receipt carries the viewer's phone address")
    return Node("receipt", {
        "from": STATUS_JID, **({"type": "read"} if viewed else {}), "id": id,
        "participant": JID(address.user, "lid", flags=1), "class": "status",
        **({"participant_pn": primary(viewer_phone, "s.whatsapp.net")} if viewed else {}),
        "t": str(timestamp),
    })


def forwarded_status_retry_receipt(node, viewer):
    a = attributes(node)
    if (node.tag != "receipt" or not is_status_address(a.get("to")) or a.get("type") != "retry"
            or a.get("class") != "status" or set(a) != {"to", "id", "type", "participant", "class"}
            or node.data is not None):
        raise ValueError("Invalid Status retry routing")
    address = primary(viewer, "lid")
    forwarded = Node("receipt", {
        "from": STATUS_JID, "type": "retry", "id": a["id"],
        "participant": JID(address.user, "lid", flags=1), "class": "status",
    }, children=node.children)
    return parse_retry(forwarded)


__all__ = [
    "SERVER", "STATUS_JID", "acknowledge_missing_bypassed_status", "acknowledge_status_receipt", "audience_request",
    "encode_audience_result",
    "encode_status_ack", "encode_status_frame", "first_status_retry_receipt", "forwarded_status_receipt",
    "forwarded_status_retry_receipt",
    "is_status_address", "primary",
    "read_audience", "read_audience_policy", "read_status_reaction", "read_status_retry_send", "read_status_send",
    "status_node", "status_pairwise_scope", "status_reaction_node", "status_receipt", "status_receipt_result", "status_retry_node",
    "status_retry_receipt",
]

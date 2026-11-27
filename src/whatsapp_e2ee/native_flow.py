"""Native Flow name consistency observed in Android 2.26.43.76."""

from protocol_tree_node import Node

from whatsapp_e2ee import payload
from whatsapp_e2ee.stanza import attributes, one

__all__ = [
    "interactive_body",
    "url_flow_name",
    "url_flow_envelope",
    "validate_url_flow",
    "url_flow_options",
]


def interactive_body(message):
    for _ in range(10):
        if message.HasField("device_sent_message"):
            message = message.device_sent_message.message
        elif message.HasField("view_once_message"):
            message = message.view_once_message.message
        elif message.HasField("ephemeral_message"):
            message = message.ephemeral_message.message
        else:
            return message
    raise ValueError("Native Flow nesting exceeds the supported depth")


def url_flow_name(message):
    message = interactive_body(message)
    if not message.HasField("interactive_message"):
        return None
    card = message.interactive_message
    if not card.HasField("native_flow_message"):
        return None
    buttons = card.native_flow_message.buttons
    return "cta_url" if buttons and all(button.name == "cta_url" for button in buttons) else None


def url_flow_envelope():
    return Node("biz", children=(Node("interactive", {"type": "native_flow", "v": "1"}, children=(
        Node("native_flow", {"name": "cta_url"}),
    )),))


def validate_url_flow(node, message):
    """Apply Android's flow-name pairing check after decryption."""
    if url_flow_name(message) is None:
        return
    biz = one(node, "biz")
    interactive = one(biz, "interactive") if biz is not None else None
    if interactive is not None and attributes(interactive).get("type") == "native_flow":
        flow = one(interactive, "native_flow")
        name = attributes(flow).get("name") if flow is not None else None
    else:
        name = attributes(biz).get("native_flow_name") if biz is not None else None
    if name not in ("cta_url", "mixed", "quick_reply"):
        raise ValueError("InvalidInconsistentFlowName")


def url_flow_options(raw):
    """Android serializes the image inside the card, without a top-level media hint."""
    message = interactive_body(payload.parse(raw))
    if url_flow_name(message) is None:
        return None
    header = message.interactive_message.header
    media = header.WhichOneof("media")
    if media not in (None, "image_message"):
        raise ValueError("Unsupported URL card header media")
    if header.has_media_attachment != (media is not None):
        raise ValueError("URL card header media flag does not match its attachment")
    if media == "image_message":
        image = header.image_message
        if (image.mimetype not in ("image/jpeg", "image/png") or image.file_length <= 0
                or any(len(getattr(image, field)) != 32 for field in (
                    "media_key", "file_sha256", "file_enc_sha256",
                )) or not (image.direct_path or image.url)):
            raise ValueError("Incomplete URL card image descriptor")
    return {"message_type": "text", "enc_attributes": None}

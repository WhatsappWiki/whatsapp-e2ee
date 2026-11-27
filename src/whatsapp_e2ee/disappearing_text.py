"""The timed text form carried inside authenticated Signal ciphertext."""

from dataclasses import replace

from whatsapp_e2ee import content, payload


def encode(text, duration, setting_timestamp, *, context=None, initiated_by_me=None):
    if type(duration) is not int or duration not in (86400, 604800, 7776000):
        raise ValueError("Unsupported disappearing message duration")
    if setting_timestamp is not None and (type(setting_timestamp) is not int or setting_timestamp <= 0):
        raise ValueError("Invalid disappearing message setting time")
    timed = replace(context or content.Context(), expiration=duration,
                    ephemeral_setting_timestamp=setting_timestamp)
    raw = content.encode_text(text, extended=True, context=timed,
                              text_options=content.TextOptions(0, 0))
    if initiated_by_me is None:
        return raw
    if type(initiated_by_me) is not bool:
        raise TypeError("Disappearing message initiator direction must be a bool")
    message = payload.parse(raw)
    mode = message.extended_text_message.context_info.disappearing_mode
    mode.initiator = 0
    mode.trigger = 1
    mode.initiated_by_me = initiated_by_me
    return message.SerializeToString()


def expiration(decoded):
    context = decoded.context
    if decoded.kind != "extended_text" or context is None or context.expiration is None:
        return None
    return context.expiration, context.ephemeral_setting_timestamp


__all__ = ["encode", "expiration"]

"""Typed Io1 metadata and Inq backup envelopes for the local A05 profile."""

import base64
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.message import DecodeError

__all__ = [
    "ContactBackupKey", "ContactMetadata", "decode_contact_metadata", "encode_contact_metadata",
    "open_contact_metadata", "seal_contact_metadata",
]

_IV_BYTES = 12
_TAG_BYTES = 16
_SCRATCH_BYTES = 1024
_MAX_CONTAINER_BYTES = _SCRATCH_BYTES + 23
_MAX_BASE64_LENGTH = 4 * ((_MAX_CONTAINER_BYTES + 2) // 3)
_UINT32_MASK = (1 << 32) - 1
_A05_FIELDS = ('first_name', 'last_name', 'business_name', 'sync_policy', 'padding')

_Field = descriptor_pb2.FieldDescriptorProto
_METADATA_FIELDS = (
    (1, 'first_name', _Field.TYPE_STRING),
    (2, 'last_name', _Field.TYPE_STRING),
    (3, 'business_name', _Field.TYPE_STRING),
    (4, 'sync_policy', _Field.TYPE_ENUM),
    (5, 'padding', _Field.TYPE_BYTES),
    (6, 'username', _Field.TYPE_STRING),
    (7, 'phone_number', _Field.TYPE_STRING),
    (8, 'lid', _Field.TYPE_UINT64),
    (9, 'version', _Field.TYPE_UINT64),
    (10, 'third_party_user_id', _Field.TYPE_STRING),
    (11, 'birthday', _Field.TYPE_STRING),
)
_CONTAINER_FIELDS = (
    (1, 'iv', _Field.TYPE_BYTES),
    (2, 'key_id', _Field.TYPE_UINT32),
    (3, 'contact_metadata_encrypted', _Field.TYPE_BYTES),
)


def _build_messages():
    schema = descriptor_pb2.FileDescriptorProto(
        name='local_contact_backup.proto', package='contact_backup', syntax='proto3'
    )
    policy = schema.enum_type.add(name='SyncPolicy')
    policy.value.add(name='SYNC_TO_DEVICE', number=0)
    policy.value.add(name='NOT_SYNC_TO_DEVICE', number=1)
    for name, fields in (('Io1', _METADATA_FIELDS), ('Inq', _CONTAINER_FIELDS)):
        message = schema.message_type.add(name=name)
        for index, (number, field_name, field_type) in enumerate(fields):
            message.oneof_decl.add(name='_' + field_name)
            wire_field = message.field.add(
                name=field_name, number=number, type=field_type,
                label=_Field.LABEL_OPTIONAL, proto3_optional=True, oneof_index=index,
            )
            if field_type == _Field.TYPE_ENUM:
                wire_field.type_name = '.contact_backup.SyncPolicy'
    pool = descriptor_pool.DescriptorPool()
    pool.Add(schema)
    return tuple(
        message_factory.GetMessageClass(pool.FindMessageTypeByName('contact_backup.' + name))
        for name in ('Io1', 'Inq')
    )


_Io1, _Inq = _build_messages()


def _require_unsigned(value, bits, name):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f'{name} must be a uint{bits}')


@dataclass(frozen=True)
class ContactBackupKey:
    """Trusted caller-supplied Io2 values for one local account."""

    account_id: str
    key_id: int
    client_secret_key_data: bytes = field(repr=False)

    def __post_init__(self):
        if type(self.account_id) is not str or not self.account_id:
            raise ValueError('A local account identity is required')
        _require_unsigned(self.key_id, 64, 'Io2 key_id')
        if type(self.client_secret_key_data) is not bytes or len(self.client_secret_key_data) not in (16, 24, 32):
            raise ValueError('Io2 key material must have a valid AES length')

    @property
    def wire_key_id(self) -> int:
        # Java long-to-int preserves these bits. Inq serializes them as uint32.
        return self.key_id & _UINT32_MASK


@dataclass(frozen=True, repr=False)
class ContactMetadata:
    """None means absent. Empty strings, empty padding and zero retain presence."""

    first_name: str | None = None
    last_name: str | None = None
    business_name: str | None = None
    sync_policy: int | None = None
    padding: bytes | None = None
    username: str | None = None
    phone_number: str | None = None
    lid: int | None = None
    version: int | None = None
    third_party_user_id: str | None = None
    birthday: str | None = None


def encode_contact_metadata(metadata: ContactMetadata) -> bytes:
    """Encode caller-supplied typed Io1 values with the local sync/padding bounds."""
    if type(metadata) is not ContactMetadata:
        raise TypeError('Expected ContactMetadata')
    message = _Io1()
    for _, name, field_type in _METADATA_FIELDS:
        value = getattr(metadata, name)
        if value is None:
            continue
        if field_type == _Field.TYPE_STRING:
            if type(value) is not str or len(value) > _SCRATCH_BYTES:
                raise ValueError(f'{name} must be a bounded string')
        elif field_type == _Field.TYPE_ENUM:
            if type(value) is not int or value not in (0, 1):
                raise ValueError('sync_policy must be 0 or 1')
        elif field_type == _Field.TYPE_UINT64:
            _require_unsigned(value, 64, name)
        elif type(value) is not bytes or len(value) > 32:
            raise ValueError('padding must be bytes with length 0 through 32')
        try:
            setattr(message, name, value)
        except UnicodeEncodeError:
            raise ValueError(f'{name} must be valid UTF-8') from None
    raw = message.SerializeToString(deterministic=True)
    if len(raw) > _SCRATCH_BYTES:
        raise ValueError('Io1 exceeds the observed plaintext scratch capacity')
    return raw


def _parse(message_type, raw, maximum):
    if type(raw) is not bytes or len(raw) > maximum:
        raise ValueError('Invalid protobuf input type or size')
    message = message_type()
    try:
        message.ParseFromString(raw)
    except DecodeError:
        raise ValueError('Malformed contact backup protobuf') from None
    return message


def decode_contact_metadata(raw: bytes) -> ContactMetadata:
    """Decode the local canonical Io1 profile, with explicit field presence."""
    message = _parse(_Io1, raw, _SCRATCH_BYTES)
    metadata = ContactMetadata(**{
        name: getattr(message, name) for _, name, _ in _METADATA_FIELDS if message.HasField(name)
    })
    if encode_contact_metadata(metadata) != raw:
        raise ValueError('Io1 differs from the supported canonical encoding')
    return metadata


def _require_account(account_id, key):
    if type(key) is not ContactBackupKey:
        raise TypeError('Expected a trusted ContactBackupKey')
    if type(account_id) is not str or account_id != key.account_id:
        raise ValueError('Backup key does not belong to the local account')


def _require_a05_fields(metadata):
    if any(getattr(metadata, name) is None for name in _A05_FIELDS):
        raise ValueError('A05 requires first name, last name, business name, sync policy and padding')


def seal_contact_metadata(
    metadata: ContactMetadata, *, account_id: str, key: ContactBackupKey,
    iv_source: Callable[[int], bytes] = secrets.token_bytes,
) -> str:
    """Create one standard padded Base64 Inq using an account-bound local key."""
    _require_account(account_id, key)
    plaintext = encode_contact_metadata(metadata)
    _require_a05_fields(metadata)
    if len(plaintext) + _TAG_BYTES > _SCRATCH_BYTES:
        raise ValueError('Encrypted Io1 would exceed the observed cipher scratch capacity')
    iv = iv_source(_IV_BYTES)
    if type(iv) is not bytes or len(iv) != _IV_BYTES:
        raise ValueError('A05 requires a 12-byte IV')
    encrypted = AESGCM(key.client_secret_key_data).encrypt(iv, plaintext, None)
    envelope = _Inq(iv=iv, key_id=key.wire_key_id, contact_metadata_encrypted=encrypted)
    return base64.b64encode(envelope.SerializeToString(deterministic=True)).decode('ascii')


def _decode_envelope(encoded):
    if type(encoded) is not str or not encoded or len(encoded) > _MAX_BASE64_LENGTH:
        raise ValueError('Invalid Inq Base64 input type or size')
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise ValueError('Malformed Inq Base64') from None
    if base64.b64encode(raw).decode('ascii') != encoded:
        raise ValueError('Inq requires canonical padded Base64')
    message = _parse(_Inq, raw, _MAX_CONTAINER_BYTES)
    if not all(message.HasField(name) for _, name, _ in _CONTAINER_FIELDS):
        raise ValueError('Inq is missing a required A05 field')
    if len(message.iv) != _IV_BYTES or not _TAG_BYTES <= len(message.contact_metadata_encrypted) <= _SCRATCH_BYTES:
        raise ValueError('Invalid Inq IV or ciphertext length')
    canonical = _Inq(iv=message.iv, key_id=message.key_id,
                     contact_metadata_encrypted=message.contact_metadata_encrypted)
    if canonical.SerializeToString(deterministic=True) != raw:
        raise ValueError('Inq differs from the supported canonical encoding')
    return message


def open_contact_metadata(encoded: str, *, account_id: str, key: ContactBackupKey) -> ContactMetadata:
    """Authenticate one local backup envelope using the explicit trusted key."""
    _require_account(account_id, key)
    message = _decode_envelope(encoded)
    if message.key_id != key.wire_key_id:
        raise ValueError('Inq key_id differs from the supplied key')
    try:
        raw = AESGCM(key.client_secret_key_data).decrypt(message.iv, message.contact_metadata_encrypted, None)
    except InvalidTag:
        raise ValueError('Contact backup authentication failed') from None
    metadata = decode_contact_metadata(raw)
    _require_a05_fields(metadata)
    return metadata

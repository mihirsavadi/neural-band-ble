"""Meta Neural Band protocol core + CLI.

Layers, outermost first:
  bridge framing  -> raw bytes of the band's L2CAP channel (a bridge moves them)
  AirShield       -> encrypted, authenticated records
  DataX           -> channels, typed messages
  input service   -> protobuf RPC + sensor streams

All protocol logic lives here; bridges never see a key or plaintext.
Follows band-core (896kb, MIT) and kinesis (callbacked, MIT); see NOTICE.md.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BRIDGE_PORT = 8444
MSG_DATA, MSG_JSON = 1, 2

# Opens the input service on a channel; later requests there carry no words.
SERVICE_OPEN = (0x8100CE56, 0x02000314)
RPC_RESPONSE = 0x02000315
SERVICE_REJECTED = 0x0300C001
BAND_UPDATE = 0x02000316  # unasked: the band's own log lines, stream changes and so on
LINK_SETUP = 0x02001000
RAW_EMG, INFERENCE, GESTURE = 0x0200020A, 0x0200020C, 0x0200020D
GYRO, QUAT = 0x0200020F, 0x02000212

# StreamControlReq fields
STREAMS = {"emg": 2, "gestures": 3, "inference": 4, "gyro": 6, "quat": 8}

FINGERS = ("unknown", "thumb", "index", "middle", "notApplicable")
ACTIONS = ("unknown", "press", "release", "tap", "doubletap", "click", "up", "down", "left",
           "right", "wake", "swipeIn", "swipeOut", "ia", "partialPress", "partialRelease",
           "partialClick", "partialUp", "partialDown", "partialLeft", "partialRight")
DERIVED = ("unknown", "singleTap", "doubleTap", "buttonHold", "buttonRelease", "buttonUp",
           "buttonDown", "buttonLeft", "buttonRight", "buttonPress", "buttonHoldRelease")

IDENTITY_ERRORS = {
    0x1041: "invalid nonce", 0x1042: "wrong Meta account",
    0x1043: "the band belongs to a different owner key",
    0x1044: "invalid signature", 0x1045: "invalid time", 0xC001: "service not available",
}


class BandError(Exception):
    pass


class BadMessage(BandError):
    """One protobuf message that does not read as expected."""


# ---------------------------------------------------------------- protobuf

def varint(value):
    out = bytearray()
    while value > 127:
        out.append(value & 127 | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def pb_int(field, value):
    return varint(field << 3) + varint(value)


def pb_bytes(field, value):
    return varint(field << 3 | 2) + varint(len(value)) + value


def pb_parse(data):
    """{field: [values]}; ints for varints, bytes for everything else."""
    def read(i):
        value = shift = 0
        while True:
            if i >= len(data) or shift > 63:
                raise BadMessage("bad protobuf varint")
            byte = data[i]
            value |= (byte & 127) << shift
            i += 1
            if byte < 128:
                return value, i
            shift += 7

    fields, i = {}, 0
    while i < len(data):
        tag, i = read(i)
        wire = tag & 7
        if tag >> 3 == 0:
            raise BadMessage("bad protobuf field number")
        if wire == 0:
            value, i = read(i)
        elif wire in (1, 2, 5):
            size, i = (8, i) if wire == 1 else (4, i) if wire == 5 else read(i)
            if size > len(data) - i:
                raise BadMessage("truncated protobuf field")
            value, i = data[i:i + size], i + size
        else:
            raise BadMessage("unsupported protobuf wire type")
        fields.setdefault(tag >> 3, []).append(value)
    return fields


def geti(fields, number, default=0):
    value = fields.get(number, [default])[-1]
    if not isinstance(value, int):
        raise BadMessage(f"protobuf field {number} is not an integer")
    return value


def getb(fields, number, size=None):
    value = fields.get(number, [None])[-1]
    if not isinstance(value, bytes) or (size is not None and len(value) != size):
        raise BadMessage(f"protobuf field {number} is missing or has the wrong size")
    return value


# --------------------------------------------------------------- AirShield

def _sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


class CipherState:
    """One direction. Scheme 3 = older firmware, 26 = newer (the band offers 27, uses 26)."""

    def __init__(self, scheme, secret, challenge, seed, iv, counter):
        hashed = _sha(secret)
        if scheme == 3:
            ikm, salt = hashed, _sha(hashed, challenge, seed)
        else:
            ikm, salt = secret, _sha(challenge, seed)
        self.key = HKDF(hashes.SHA256(), 32, salt, b"AirShield").derive(ikm)
        self.prefix = b"" if scheme == 3 else b"\x02\x02\x00\x00"
        self.pad_aligned = scheme != 3
        self.iv, self.counter = iv, counter

    def _tag(self, body):
        data = self.prefix + struct.pack("<I", self.counter) + body
        return hmac.digest(self.key, data, "sha256")[:8]

    def _advance(self, ciphertext):
        self.iv = ciphertext[-16:]
        self.counter = (self.counter + 1) & 0xFFFFFFFF

    def encrypt(self, frame):
        pad = 16 - len(frame) % 16
        if pad == 16 and not self.pad_aligned:
            pad = 0
        padded = frame + bytes([0xC0 + pad]) * pad
        if not 0 < len(padded) <= 4096:
            raise BandError("frame does not fit one record")
        enc = Cipher(algorithms.AES(self.key), modes.CBC(self.iv)).encryptor()
        ciphertext = enc.update(padded) + enc.finalize()
        body = bytes([len(ciphertext) // 16 - 1]) + ciphertext
        record = b"\x40" + self._tag(body) + body
        self._advance(ciphertext)
        return record

    def decrypt(self, record):
        if not hmac.compare_digest(self._tag(record[9:]), record[1:9]):
            raise BandError("packet authentication failed (wrong keys or corrupted stream)")
        ciphertext = record[10:]
        dec = Cipher(algorithms.AES(self.key), modes.CBC(self.iv)).decryptor()
        plaintext = dec.update(ciphertext) + dec.finalize()
        self._advance(ciphertext)
        return plaintext


class RecordReader:
    """Splits the byte stream into records; relay and control records are skipped."""

    def __init__(self, cipher):
        self.cipher, self.pending, self.skipped = cipher, bytearray(), 0

    def feed(self, data):
        self.pending += data
        out, buf = [], self.pending
        while len(buf) >= 2:
            marker = buf[0]
            if marker in (0x81, 0x82) and buf[1] <= 1:
                size = 2
            elif marker in (1, 2):
                size = 3 + buf[1]
            elif marker in (0x40, 0x41, 0x42):
                if len(buf) < 10:
                    break
                size = 10 + (buf[9] + 1) * 16
            else:
                raise BandError(f"unknown record marker {marker:#04x}")
            if len(buf) < size:
                break
            if marker == 0x40:
                out.append(self.cipher.decrypt(bytes(buf[:size])))
            else:
                self.skipped += 1
            del buf[:size]
        return out


# ------------------------------------------------------------------- DataX

def datax(channel, words, payload=b""):
    body = b"".join(struct.pack(">I", w) for w in words) + payload
    if len(body) > 0x7FFF:
        raise BandError("DataX frame too large")
    return struct.pack(">HH", len(body) | (0x8000 if words else 0), channel) + body


def read_frames(data):
    """-> ([(channel, words, payload)], leftover bytes)"""
    frames = []
    while len(data) >= 4:
        length, channel = struct.unpack_from(">HH", data)
        size = (length & 0x7FFF) + 4
        if len(data) < size:
            break
        frame, data = data[:size], data[size:]
        offset, words, more = 4, [], bool(length & 0x8000)
        while more:
            if offset + 4 > size:
                raise BandError("truncated DataX header")
            words.append(struct.unpack_from(">I", frame, offset)[0])
            offset += 4
            more = bool(words[-1] & 0x80000000)
        frames.append((channel, words, frame[offset:]))
    return frames, data


def unpad(data):
    pad = data[-1] - 0xC0 if data else 0
    if 1 <= pad <= 16 and data.endswith(bytes([data[-1]]) * pad):
        return data[:-pad]
    return data


class DataXReader:
    """Reassembles frames that span records."""

    def __init__(self, always_padded):
        self.always_padded, self.pending = always_padded, b""

    def feed(self, record):
        self.pending += unpad(record) if self.always_padded else record
        frames, self.pending = read_frames(self.pending)
        if not self.always_padded:
            # Older firmware pads unaligned records only, so only a leftover can be padding.
            self.pending = unpad(self.pending)
        return frames


# ---------------------------------------------------------------- identity

def point64(public_key):
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint)[1:]


def public_from_point(point):
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + point)
    except ValueError as error:
        raise BandError("invalid P-256 point") from error


def trust_digest(challenge, receiver_point, seed, sender_point):
    return _sha(_sha(challenge, receiver_point), _sha(seed, sender_point))


PREHASHED = ec.ECDSA(utils.Prehashed(hashes.SHA256()))


def sign_raw(private_key, digest):
    r, s = utils.decode_dss_signature(private_key.sign(digest, PREHASHED))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_raw(public_key, digest, signature):
    der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"),
                                     int.from_bytes(signature[32:], "big"))
    try:
        public_key.verify(der, digest, PREHASHED)
        return True
    except InvalidSignature:
        return False


class Owner:
    """The owner key: 32 raw bytes, optionally followed by the band's 65-byte public key."""

    def __init__(self, raw):
        if len(raw) not in (32, 97):
            raise BandError("owner key must be 32 or 97 bytes")
        try:
            self.private = ec.derive_private_key(int.from_bytes(raw[:32], "big"), ec.SECP256R1())
        except ValueError as error:
            raise BandError("invalid owner key") from error
        self.band_public = public_from_point(raw[33:]) if len(raw) == 97 else None

    @classmethod
    def load(cls, path):
        """An Air Gestures export (air-gestures-band.json) or a raw owner.key."""
        raw = Path(path).read_bytes()
        if len(raw) not in (32, 97):
            try:
                bundle = json.loads(raw)
                if bundle.get("format") != "air-gestures-band":
                    raise BandError("not an air-gestures-band export")
                raw = base64.b64decode(bundle["owner_key"], validate=True)
            except (ValueError, KeyError, AttributeError) as error:
                raise BandError("could not read the owner key export") from error
        return cls(raw)


# ----------------------------------------------------------------- session

def _is_reply(payload):
    """A request id and a result code (0-5)? A log line has neither; a sample's field 2 is a timestamp."""
    try:
        fields = pb_parse(payload)
        return 1 in fields and geti(fields, 2, -1) in range(6)
    except BadMessage:
        return False


def _optional(fields, number, kind=int):
    """A field we only display, so an odd type reads as None instead of failing."""
    value = fields.get(number, [None])[-1]
    return value if isinstance(value, kind) else None


def _name(table, value):
    return table[value] if value < len(table) else f"unknown:{value}"


class Session:
    """Sans-IO: write request(), then feed() what the band sends and write what it returns.

    feed() -> (bytes to send, [event dicts]). Any BandError is fatal for the connection.
    """

    def __init__(self, owner, streams=("gestures", "gyro", "quat")):
        unknown = set(streams) - STREAMS.keys()
        if unknown or not streams:
            raise BandError(f"unknown streams: {', '.join(sorted(unknown)) or '(none given)'}")
        self.owner, self.streams = owner, tuple(dict.fromkeys(streams))
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.point = point64(self.private.public_key())
        self.challenge, self.seed, self.iv = os.urandom(16), os.urandom(32), os.urandom(16)
        self.base = int.from_bytes(os.urandom(4), "big")
        self.stage = "encryption"
        self.scheme = self.peer_point = self.peer_challenge = self.peer_seed = None
        self.tx = self.records = self.frames = None
        self.setup = b""
        self.types, self.opened = {}, set()
        self.host_trusted = self.band_trusted = self.link_sent = False
        self.band_verified = self.stop_acknowledged = self.emg_ok = False
        self.next_id = 100

    # -- outgoing
    def request(self):
        return datax(0x8001, (0x81000005, 0x02000001),
                     pb_bytes(1, self.point) + pb_bytes(2, self.challenge) + pb_int(3, 0)
                     + pb_int(4, 31) + pb_int(7, 16))

    def _rpc(self, channel, body, request_id=None):
        if request_id is None:
            self.next_id += 1
            request_id = self.next_id
        words = () if channel in self.opened else SERVICE_OPEN
        self.opened.add(channel)
        return self.tx.encrypt(datax(channel, words, pb_int(1, request_id) + body))

    @staticmethod
    def _control(names, on):
        return pb_bytes(4, b"".join(pb_int(STREAMS[n], int(on)) for n in names))

    def _ready(self):
        if self.stage != "streaming":
            raise BandError("the band is not ready yet")

    def set_streams(self, streams):
        """Change what is streaming without reconnecting."""
        self._ready()
        if not streams or set(streams) - STREAMS.keys():
            raise BandError("unknown or no streams")
        if "emg" in streams and not self.emg_ok:
            raise BandError("the band has not confirmed an EMG layout we can decode")
        names = dict.fromkeys((*self.streams, *streams))
        self.streams = tuple(dict.fromkeys(streams))
        return self._rpc(0x8005, pb_bytes(4, b"".join(pb_int(STREAMS[n], int(n in streams)) for n in names)))

    def battery(self):
        self._ready()
        return self._rpc(0x8008, pb_bytes(2, b""))

    def buzz(self, duration=150, amplitude=200):
        """duration is the raw protocol value (believed to be ms); amplitude is 0-255."""
        self._ready()
        if not 1 <= duration <= 1000 or not 0 <= amplitude <= 255:
            raise BandError("duration must be 1-1000 and amplitude 0-255")
        return self._rpc(0x8006, pb_bytes(17, pb_bytes(1, pb_int(1, duration) + pb_int(3, amplitude))))

    def stop(self):
        """Turn the streams off, on the channel that turned them on. Empty if nothing is on."""
        if self.stage != "streaming":
            return b""
        self.stage = "stopping"
        return self._rpc(0x8005, self._control(self.streams, False), 4)

    # -- incoming
    def feed(self, data):
        out, events = b"", []
        if self.records is None:
            self.setup += data
            while self.records is None and len(self.setup) >= 4:
                if not self.setup[0] & 0x80:
                    raise BandError("unexpected bytes before encryption")
                size = (struct.unpack_from(">H", self.setup)[0] & 0x7FFF) + 4
                if len(self.setup) < size:
                    break
                frame, self.setup = self.setup[:size], self.setup[size:]
                out += self._setup_frame(frame)
            if self.records is None:
                return out, events
            data, self.setup = self.setup, b""
        for record in self.records.feed(data):
            for channel, words, payload in self.frames.feed(record):
                try:
                    reply, produced = self._frame(channel, words, payload)
                except BadMessage as error:
                    # The record was authentic, so lose the message, not the link (band-core saw
                    # this on firmware build 64). During setup it is still fatal.
                    if self.stage not in ("streaming", "stopping"):
                        raise
                    reply, produced = b"", [{"type": "skipped", "channel": channel & 0x7F, "why": str(error)}]
                out += reply
                events += produced
        return out, events

    def _setup_frame(self, frame):
        _, words, payload = read_frames(frame)[0][0]
        kind, fields = words[-1], pb_parse(payload)
        point = getb(fields, 1, 64)
        peer = public_from_point(point)
        if kind == 0x02000001:
            offered = geti(fields, 4)  # a bitmask
            if self.peer_point or geti(fields, 3) != 0 or not (offered & 24 or offered & 3 == 3):
                raise BandError(f"unsupported encryption offer ({offered})")
            self.scheme = 26 if offered & 24 else 3
            self.peer_point, self.peer_challenge = point, getb(fields, 2, 16)
            return datax(1, (0x02000002,), pb_bytes(1, self.point) + pb_bytes(2, self.seed)
                         + pb_bytes(3, self.iv) + pb_int(4, self.base) + pb_int(5, self.scheme))
        if kind == 0x02000002:
            if point != self.peer_point:
                raise BandError("unexpected encryption response")
            secret = self.private.exchange(ec.ECDH(), peer)
            self.peer_seed, counter = getb(fields, 2, 32), geti(fields, 4)
            if counter > 0xFFFFFFFF:
                raise BandError("invalid packet counter")
            self.tx = CipherState(self.scheme, secret, self.peer_challenge, self.seed, self.iv, self.base)
            self.records = RecordReader(CipherState(self.scheme, secret, self.challenge, self.peer_seed,
                                                    getb(fields, 3, 16), counter))
            self.frames = DataXReader(self.scheme != 3)
            self.stage = "trust"
            digest = trust_digest(self.peer_challenge, self.peer_point, self.seed, self.point)
            return self.tx.encrypt(datax(0x8002, (0x81000024, 0x02001000),
                                         pb_bytes(1, _sha(point64(self.owner.private.public_key())))
                                         + pb_bytes(2, sign_raw(self.owner.private, digest))))
        raise BandError("unrecognized setup message")

    def _frame(self, raw_channel, words, payload):
        # Newer firmware sets extra per-connection bits (0x1c00); route without them.
        channel = raw_channel & 0x80FF
        if words:
            self.types[channel] = words[-1]
        kind = self.types.get(channel)
        if kind is None:
            return b"", []
        # Newer firmware logs on the channels it answers on, and may then answer without words.
        if (not words and self.stage != "trust" and (kind == BAND_UPDATE or kind >> 24 == 3)
                and _is_reply(payload)):
            kind = RPC_RESPONSE
        if self.stage == "trust":
            return self._trust(raw_channel, channel, kind, payload), []
        if self.stage == "info" and channel & 0x7FFF == 3:
            return self._device_info(kind, payload)
        if self.stage in ("streaming", "stopping"):
            return self._stream(channel & 0x7FFF, kind, payload)
        return b"", []

    def _trust(self, raw_channel, channel, kind, payload):
        out = b""
        if kind >> 24 == 3 and channel == 2:
            if kind != 0x03001000:
                code = kind & 0xFFFF
                raise BandError(f"the band rejected the owner key: {IDENTITY_ERRORS.get(code, hex(code))}")
            self.host_trusted = True
        elif kind == 0x02001001 and channel & 0x8000 and not self.band_trusted:
            signature = getb(pb_parse(payload), 2, 64)
            if self.owner.band_public:
                digest = trust_digest(self.challenge, self.point, self.peer_seed, self.peer_point)
                if not verify_raw(self.owner.band_public, digest, signature):
                    raise BandError("the band's identity proof did not verify")
                self.band_verified = True
            self.band_trusted = True
            out = self.tx.encrypt(datax(raw_channel & 0x7FFF, (0x03001000,)))
        elif kind == LINK_SETUP and channel == 0x8001 and self.link_sent:
            if geti(pb_parse(payload), 1) != 1:
                raise BandError("the band refused link setup; is another app or device connected to it?")
            self.stage = "info"
            return self._rpc(0x8003, pb_bytes(3, b""), 1)
        if self.host_trusted and self.band_trusted and not self.link_sent:
            self.link_sent = True
            out += self.tx.encrypt(datax(0x8001, (LINK_SETUP,), pb_int(1, 1) + pb_bytes(2, os.urandom(16))))
        return out

    def _device_info(self, kind, payload):
        if kind == SERVICE_REJECTED:
            raise BandError("the band rejected the input service (0xc001)")
        fields = pb_parse(payload)
        if kind != RPC_RESPONSE or geti(fields, 1) != 1:
            return b"", []
        if geti(fields, 2) != 1:
            raise BandError(f"device info failed (status {geti(fields, 2)})")
        info = pb_parse(getb(fields, 4))

        def text(number):
            return [v.decode("utf-8", "replace") for v in info.get(number, []) if isinstance(v, bytes)]

        event = {"type": "device", "scheme": self.scheme, "band_verified": self.band_verified,
                 "revision": "".join(text(2)), "build": "".join(text(3)), "stage": "".join(text(4)),
                 "model": "".join(text(5)), "models": text(10), "protocol": _optional(info, 15)}
        self.stage = "streaming"
        # EMG is only requested once the config read shows a layout we can decode.
        first = [n for n in self.streams if n != "emg"]
        out = self._rpc(0x8005, pb_bytes(4, b""), 2)
        if first:
            out += self._rpc(0x8005, self._control(first, True), 3)
        out += self._rpc(0x8006, pb_bytes(5, b""), 1)
        # Wake it (deviceState 2 = active): in standby a band sends motion but no gestures.
        out += self._rpc(0x8006, pb_bytes(5, pb_int(6, 2)), 2)
        return out, [event]

    def _stream(self, channel, kind, payload):
        if kind == SERVICE_REJECTED:
            if channel == 5:
                raise BandError("the band rejected the stream subscription")
            return b"", [{"type": "rejected", "channel": channel}]
        if kind == RPC_RESPONSE:
            return self._reply(channel, pb_parse(payload))
        if kind == BAND_UPDATE:
            fields = pb_parse(payload)
            if 3 in fields:
                line = getb(pb_parse(getb(fields, 3)), 1).decode("utf-8", "replace").rstrip()
                return b"", [{"type": "log", "channel": channel, "text": line}]
            return b"", [{"type": "update", "channel": channel, "hex": payload.hex()}]
        if self.stage == "stopping" or kind not in (RAW_EMG, INFERENCE, GESTURE, GYRO, QUAT):
            return b"", []
        fields = pb_parse(payload)
        event = {"type": None, "seq": geti(fields, 1), "t_us": geti(fields, 2)}
        if kind == RAW_EMG:  # 16 samples x 8 channels, little-endian u16, interleaved by sample
            event |= {"type": "emg", "raw": getb(fields, 3, 256)}
        elif kind == GYRO:
            event |= {"type": "gyro", "xyz": struct.unpack("<3h", getb(fields, 3, 6))}
        elif kind == QUAT:
            event |= {"type": "quat", "q": struct.unpack("<4f", getb(fields, 3, 16))}
        elif kind == GESTURE:
            event |= {"type": "gesture", "finger": _name(FINGERS, geti(fields, 3)),
                      "action": _name(ACTIONS, geti(fields, 4)), "derived": _name(DERIVED, geti(fields, 5))}
        else:
            scores = getb(fields, 3)
            count = len(scores) // 4
            event |= {"type": "inference", "pipeline": geti(fields, 10),
                      "scores": struct.unpack(f"<{count}f", scores[:count * 4])}
        return b"", [event]

    def _reply(self, channel, fields):
        request, status = geti(fields, 1), geti(fields, 2)
        if channel == 5:
            if request == 2:
                return b"", []
            if status != 1:
                raise BandError(f"stream change rejected (status {status})")
            flags = pb_parse(getb(fields, 5))
            on = [n for n, f in STREAMS.items() if geti(flags, f)]
            if request == 4:
                self.stop_acknowledged = not set(on) & set(self.streams)
                return b"", []
            return b"", [{"type": "streams", "on": on}]
        if self.stage == "stopping":
            return b"", []
        if channel == 6 and request == 1 and status == 1:
            return self._config(pb_parse(getb(fields, 6)))
        if channel == 6 and request > 100:
            return b"", [{"type": "reply", "request": request, "ok": status == 1}]
        if channel == 8 and status == 1:
            data = pb_parse(getb(pb_parse(getb(fields, 3)), 1))
            celsius, milliamps = _optional(data, 3, bytes), _optional(data, 5)
            if milliamps is not None:  # a negative int32 travels as 64-bit two's complement
                milliamps = (milliamps + (1 << 63)) % (1 << 64) - (1 << 63)
            return b"", [{"type": "battery", "percent": geti(data, 1),
                          "charging": bool(geti(data, 2)) if 2 in data else None,
                          "celsius": round(struct.unpack("<f", celsius)[0], 2)
                          if celsius and len(celsius) == 4 else None,
                          "millivolts": _optional(data, 4), "milliamps": milliamps,
                          "seconds": _optional(data, 6)}]
        return b"", []

    def _config(self, config):
        hand = {0: "right", 1: "left"}.get(geti(config, 10)) if 10 in config else None
        event, layout, out = {"type": "config", "hand": hand, "emg": None}, None, b""
        if 42 in config:
            emg = pb_parse(getb(config, 42))
            layout = tuple(geti(emg, n) for n in (1, 2, 4, 5, 10))
            event["emg"] = dict(zip(("rate", "channels", "bits", "batch", "encoding"), layout))
        self.emg_ok = layout == (2048, 8, 16, 16, 0)
        if "emg" in self.streams:
            if layout != (2048, 8, 16, 16, 0):
                raise BandError(f"unsupported EMG layout {layout}")
            out = self._rpc(0x8005, self._control(self.streams, True), 5)
        return out, [event]


def emg_samples(event):
    """16 rows of 8 unsigned ADC counts."""
    values = struct.unpack("<128H", event["raw"])
    return [values[i:i + 8] for i in range(0, 128, 8)]


class Loss:
    """EMG continuity, by sequence number and by the band's own clock (16 / 2048 s a batch)."""
    BATCH_US = 7812.5

    def __init__(self):
        self.batches = self.seq_missing = self.time_missing = 0
        self.last = None

    def add(self, event):
        self.batches += 1
        if self.last:
            self.seq_missing += max(0, event["seq"] - self.last[0] - 1)
            # The band's clock can jump by 2^32 us just after connecting (seen on build 1107599527).
            elapsed = (event["t_us"] - self.last[1]) % (1 << 32)
            self.time_missing += max(0, round(elapsed / self.BATCH_US) - 1)
        self.last = event["seq"], event["t_us"]

    def __str__(self):
        missing = max(self.seq_missing, self.time_missing)
        lost = 100 * missing / (self.batches + missing) if self.batches else 0
        return (f"{self.batches} batches ({self.batches * 16} samples per channel), missing "
                f"{self.seq_missing} by sequence, {self.time_missing} by band clock ({lost:.2f}% lost)")


# ------------------------------------------------------------------ bridge

class Bridge:
    """Client for a bridge: [type u8][length u32be][payload] over TCP."""

    def __init__(self, host="127.0.0.1", port=BRIDGE_PORT):
        try:
            self.sock = socket.create_connection((host, port), 5)
        except OSError as error:
            raise BandError(f"no bridge at {host}:{port} ({error})") from error
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buffer = bytearray()

    def send(self, kind, payload):
        if payload:
            self.sock.settimeout(10)
            self.sock.sendall(struct.pack(">BI", kind, len(payload)) + payload)

    def command(self, name):
        self.send(MSG_JSON, json.dumps({"cmd": name}).encode())

    def receive(self, timeout):
        """(type, payload), or None on timeout."""
        deadline = time.monotonic() + timeout
        while True:
            if len(self.buffer) >= 5:
                kind, size = struct.unpack_from(">BI", self.buffer)
                if size > 1 << 20:
                    raise BandError("bad bridge message")
                if len(self.buffer) >= 5 + size:
                    payload = bytes(self.buffer[5:5 + size])
                    del self.buffer[:5 + size]
                    return kind, payload
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                data = self.sock.recv(65536)
            except TimeoutError:
                return None
            if not data:
                raise BandError("the bridge closed the connection (is Band Bridge open on the phone?)")
            self.buffer += data

    def close(self):
        self.sock.close()


def run(owner, streams, seconds, on_event, host="127.0.0.1", port=BRIDGE_PORT,
        on_status=lambda text: None, on_ready=None, setup_timeout=90, poll=None):
    """Connect through a bridge, stream for `seconds`, then turn the streams off.

    on_ready(session) may return extra bytes to send once streaming starts.
    poll(session) is called at least every 50 ms, with None until streaming starts. It returns
    bytes to send, or None to stop.
    Returns the finished Session; check stop_acknowledged.
    """
    bridge, session = Bridge(host, port), None
    streaming = stopping = interrupted = False
    ends = time.monotonic() + setup_timeout
    try:
        bridge.command("connect")
        while True:
            try:
                if poll and not stopping:
                    extra = poll(session if streaming else None)
                    if extra is None and not streaming:
                        return session
                    if extra is None:
                        ends = 0.0
                    else:
                        bridge.send(MSG_DATA, extra)
                message = bridge.receive(max(0.0, min(0.05 if poll else 0.5, ends - time.monotonic())))
                if message and message[0] == MSG_JSON:
                    status = json.loads(message[1])
                    if "rssi" in status:
                        on_event({"type": "rssi", "dbm": status["rssi"]})
                        continue
                    state, detail = status.get("state"), status.get("detail", "")
                    on_status(f"{state}: {detail}" if detail else state)
                    if state == "open":
                        session = Session(owner, streams)
                        bridge.send(MSG_DATA, session.request())
                    elif state == "error" or state == "closed" and session:
                        if stopping:
                            return session
                        stage = f" during {session.stage}" if session else ""
                        raise BandError(f"band link {state}{stage}: {detail}")
                elif message and message[0] == MSG_DATA and session:
                    out, events = session.feed(message[1])
                    bridge.send(MSG_DATA, out)
                    if session.stage == "streaming" and not streaming:
                        streaming, ends = True, time.monotonic() + seconds
                        if on_ready:
                            bridge.send(MSG_DATA, on_ready(session))
                    for event in events:
                        on_event(event)
                    if session.stop_acknowledged:
                        return session
                if time.monotonic() >= ends:
                    if stopping:
                        on_status("the band did not confirm that its streams are off")
                        return session
                    if not streaming:
                        where = session.stage if session else "waiting for the band"
                        raise BandError(f"timed out ({where})")
                    stopping, ends = True, time.monotonic() + 3
                    bridge.send(MSG_DATA, session.stop())
            except KeyboardInterrupt:
                if interrupted or not streaming:
                    raise
                interrupted, ends = True, 0.0  # once: stop cleanly; twice: give up
    finally:
        try:
            bridge.command("disconnect")
        except OSError:
            pass
        bridge.close()


# --------------------------------------------------------------------- CLI

DEFAULT_KEY = Path.home() / ".neural-band" / "air-gestures-band.json"


def adb(*arguments):
    """Run adb on the USB phone; its error text, or "" when it worked or adb isn't installed."""
    sdk = Path(os.environ.get("LOCALAPPDATA", "")) / "Android/Sdk/platform-tools/adb.exe"
    try:
        result = subprocess.run([str(sdk) if sdk.exists() else "adb", "-d", *arguments],
                                capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (result.stderr.strip() or "adb failed") if result.returncode else ""


def adb_forward(port):
    """adb forward PC -> phone; skipped without adb, so other bridges work too."""
    error = adb("forward", f"tcp:{port}", f"tcp:{port}")
    if error:
        print(f"adb: {error}", file=sys.stderr)
    return error


def jsonable(event):
    return {**event, "raw": base64.b64encode(event["raw"]).decode()} if isinstance(event.get("raw"), bytes) else event


def main(argv=None):
    parser = argparse.ArgumentParser(description="Talk to a Meta Neural Band you own.")
    parser.add_argument("--key", type=Path, default=os.environ.get("NEURAL_BAND_KEY", DEFAULT_KEY),
                        help=f"owner key export (default {DEFAULT_KEY})")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=BRIDGE_PORT)
    parser.add_argument("--no-adb", action="store_true", help="don't run adb forward")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("info", help="print firmware, config and battery")
    stream = commands.add_parser("stream", help="stream sensors")
    stream.add_argument("streams", nargs="*", metavar="STREAM",
                        help=f"any of {', '.join(STREAMS)} (default: gestures gyro quat)")
    stream.add_argument("--seconds", type=float, default=30)
    stream.add_argument("--record", type=Path, help="new JSONL file for every event")
    buzz = commands.add_parser("buzz", help="vibrate the band")
    buzz.add_argument("--duration", type=int, default=150)
    buzz.add_argument("--amplitude", type=int, default=200)
    args = parser.parse_args(argv)

    streams, seconds, on_ready, target = ("gestures",), 3, Session.battery, None
    if args.command == "stream":
        streams, seconds = tuple(args.streams) or ("gestures", "gyro", "quat"), args.seconds
        target = args.record
    elif args.command == "buzz":
        on_ready = lambda session: session.buzz(args.duration, args.amplitude)

    counts, loss, record = {}, Loss(), None

    def on_event(event):
        kind = event["type"]
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "emg":
            loss.add(event)
        if record:
            record.write(json.dumps({"host": time.monotonic(), **jsonable(event)}) + "\n")
        if kind not in ("emg", "gyro", "quat", "inference"):
            print(json.dumps(event))

    try:
        if not args.key.exists():
            raise BandError(f"no owner key at {args.key} (claim the band first; see README)")
        owner = Owner.load(args.key)
        if target:
            target.parent.mkdir(parents=True, exist_ok=True)
            record = target.open("x", encoding="utf-8")
        if not args.no_adb:
            adb_forward(args.port)
        run(owner, streams, seconds, on_event, args.host, args.port,
            lambda text: print(f"[{text}]", file=sys.stderr), on_ready)
    except (BandError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        if record:
            record.close()
        if counts:
            print("events:", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
        if loss.batches:
            print("emg:", loss)
    return 0


if __name__ == "__main__":
    sys.exit(main())

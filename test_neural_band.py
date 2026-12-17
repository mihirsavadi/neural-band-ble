"""Offline tests: published crypto vectors, then whole sessions against a simulated band
speaking the bridge protocol over TCP. No Bluetooth, phone or real key needed."""
import base64
import contextlib
import io
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import dashboard
import neural_band as nb
from cryptography.hazmat.primitives.asymmetric import ec

SEQ = bytes(range(64))


class Vectors(unittest.TestCase):
    def test_scheme_3_key(self):  # band-core tests/airshield.rs
        state = nb.CipherState(3, SEQ[:32], SEQ[:16], SEQ[32:64], SEQ[:16], 0)
        self.assertEqual(state.key.hex(), "5080496832e72e0a4de90f22e7797a3c6277197b4bd29f296bd7142850db1998")

    def test_raw_secret_key(self):  # zhuowei/Starcruiser-mac vectors: same encryption key rule as 26
        secret = bytes.fromhex("f2f6f1f1a56fb52122ec338ed887338b42b976290253dbd6f48f3cc0b15b2ba8")
        state = nb.CipherState(26, secret, bytes.fromhex("c75051fb3e50142ba10c15a023777c6b"), b"A" * 32, SEQ[:16], 0)
        self.assertEqual(state.key.hex(), "d70b81653601bbc46f13c6749324fa2b680af0064592a2c663a0891d7a43875d")

    def test_records(self):  # band-core vectors, one byte at a time, across a counter wrap
        first = bytes.fromhex("40c9f748fb0f0ae8e0018675352ee743a1e58ccd288d25d27f6e72551887e4aad6fc68175e7287a1eee1")
        second = bytes.fromhex("4038cb0decaa0692b900d5962230f8734c8a3de4d262936261f1")
        def state():
            s = nb.CipherState(3, SEQ[:32], SEQ[:16], SEQ[32:64], SEQ[:16], 0xFFFFFFFF)
            s.key = SEQ[:32]
            return s
        reader, got = nb.RecordReader(state()), []
        for byte in first + bytes([0x81, 0, 1, 2, 42, 43, 44]) + second:
            got += reader.feed(bytes([byte]))
        self.assertEqual(got, [b"first block.....second block....", b"last block......"])
        sender = state()
        self.assertEqual([sender.encrypt(p) for p in got], [first, second])
        for index in (1, 12):
            bad = bytearray(first)
            bad[index] ^= 1
            with self.assertRaises(nb.BandError):
                nb.RecordReader(state()).feed(bad)

    def test_buzz_encoding(self):  # band-core src/haptics.rs
        body = nb.pb_int(1, 1) + nb.pb_bytes(17, nb.pb_bytes(1, nb.pb_int(1, 100) + nb.pb_int(3, 255)))
        self.assertEqual(body, bytes([8, 1, 0x8A, 1, 7, 0x0A, 5, 8, 0x64, 0x18, 0xFF, 1]))

    def test_frame_split_across_padded_records(self):
        frame = nb.datax(5, (nb.RAW_EMG,), bytes(40))
        reader = nb.DataXReader(True)
        self.assertEqual(reader.feed(frame[:15] + b"\xc1"), [])
        tail = frame[15:]
        pad = 16 - len(tail) % 16
        self.assertEqual(reader.feed(tail + bytes([0xC0 + pad]) * pad), [(5, [nb.RAW_EMG], bytes(40))])


    def test_loss_ignores_a_clock_jump(self):
        loss = nb.Loss()
        for seq, t_us in ((1, 100), (2, 100 + 7812 + (1 << 32)), (4, 100 + 3 * 7812 + (1 << 32))):
            loss.add({"seq": seq, "t_us": t_us})
        self.assertEqual((loss.seq_missing, loss.time_missing), (1, 1))


    def test_what_counts_as_a_reply(self):
        reply = nb.pb_int(1, 7) + nb.pb_int(2, 1)
        sample = nb.pb_int(1, 3) + nb.pb_int(2, 5_000_000) + nb.pb_bytes(3, bytes(6))
        self.assertTrue(nb._is_reply(reply))
        for other in (LOG_LINE, sample, b"", b"\x07garbled", nb.pb_int(1, 7)):
            self.assertFalse(nb._is_reply(other))


LOG_LINE = nb.pb_bytes(3, nb.pb_bytes(1, b"[00:01] <inf> test: hello\n"))


class FakeBand(threading.Thread):
    """A bridge with a band behind it, for one connection."""

    def __init__(self, scheme, owner_point, chunk=7, drop=()):
        super().__init__(daemon=True)
        self.scheme, self.owner_point, self.chunk, self.drop = scheme, owner_point, chunk, drop
        self.identity = ec.generate_private_key(ec.SECP256R1())
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.flags, self.requests, self.error = {}, [], None
        self.bits = 0x1C00 if scheme == 26 else 0

    def run(self):
        try:
            self._serve()
        except (ConnectionError, OSError):
            pass
        except Exception as error:  # surfaced by the test
            self.error = error
        finally:
            self.file.close()
            self.sock.close()
            self.server.close()

    def send(self, kind, payload):
        self.sock.sendall(struct.pack(">BI", kind, len(payload)) + payload)

    def wire(self, data):
        for i in range(0, len(data), self.chunk):
            self.send(nb.MSG_DATA, data[i:i + self.chunk])

    def reply(self, channel, words, payload=b""):
        self.wire(self.tx.encrypt(nb.datax(channel, words, payload)))

    def _serve(self):
        self.sock, _ = self.server.accept()
        file = self.file = self.sock.makefile("rb")
        private = ec.generate_private_key(ec.SECP256R1())
        self.point = nb.point64(private.public_key())
        challenge, seed, iv = os.urandom(16), os.urandom(32), os.urandom(16)
        setup, records, frames = b"", None, None
        while header := file.read(5):
            kind, size = struct.unpack(">BI", header)
            payload = file.read(size)
            if kind == nb.MSG_JSON:
                if json.loads(payload)["cmd"] == "connect":
                    self.send(nb.MSG_JSON, b'{"state":"scanning"}')
                    self.send(nb.MSG_JSON, b'{"state":"open","detail":"fake"}')
                    continue
                return
            if records is None:
                setup += payload
                for _, words, body in nb.read_frames(setup)[0]:
                    setup = b""
                    fields = nb.pb_parse(body)
                    if words[-1] == 0x02000001:
                        self.host_point, self.host_challenge = fields[1][0], fields[2][0]
                        self.wire(nb.datax(0x8001, (0x81000005, 0x02000001),
                                           nb.pb_bytes(1, self.point) + nb.pb_bytes(2, challenge)
                                           + nb.pb_int(3, 0) + nb.pb_int(4, 27 if self.scheme == 26 else 3)))
                    else:
                        assert fields[5] == [self.scheme]
                        host_seed = fields[2][0]
                        secret = private.exchange(ec.ECDH(), nb.public_from_point(self.host_point))
                        self.wire(nb.datax(1, (0x02000002,), nb.pb_bytes(1, self.point) + nb.pb_bytes(2, seed)
                                           + nb.pb_bytes(3, iv) + nb.pb_int(4, 9) + nb.pb_int(5, self.scheme)))
                        self.tx = nb.CipherState(self.scheme, secret, self.host_challenge, seed, iv, 9)
                        records = nb.RecordReader(nb.CipherState(self.scheme, secret, challenge, host_seed,
                                                                 fields[3][0], fields[4][0]))
                        frames = nb.DataXReader(self.scheme == 26)
                        self.trust = (nb.trust_digest(challenge, self.point, host_seed, self.host_point),
                                      nb.trust_digest(self.host_challenge, self.host_point, seed, self.point))
                continue
            for record in records.feed(payload):
                for channel, words, body in frames.feed(record):
                    self.handle(channel, words, nb.pb_parse(body))

    def handle(self, channel, words, fields):
        b = self.bits
        if channel == 0x8002:
            ok = fields[1][0] == nb._sha(self.owner_point) and nb.verify_raw(
                nb.public_from_point(self.owner_point), self.trust[0], fields[2][0])
            self.reply(2, (0x03001000 if ok else 0x03001043,))
            self.reply(0x8003 | b, (0x81000024, 0x02001001), nb.pb_bytes(1, bytes(12))
                       + nb.pb_bytes(2, nb.sign_raw(self.identity, self.trust[1])) + nb.pb_int(3, 1))
        elif channel == 0x8001:
            self.reply(0x8001 | b, (nb.LINK_SETUP,), nb.pb_int(1, 1) + nb.pb_bytes(2, bytes(16)))
        elif channel == 3 | b:
            assert words == [0x03001000]
        elif channel == 0x8003:
            info = nb.pb_bytes(2, b"abc+") + nb.pb_bytes(3, b"1234") + nb.pb_bytes(5, b"m1") + nb.pb_int(15, 2) + nb.pb_bytes(10, b"m1") + nb.pb_bytes(10, b"m2")
            self.reply(3, (nb.RPC_RESPONSE,), nb.pb_int(1, 1) + nb.pb_int(2, 1) + nb.pb_bytes(4, info))
        elif channel == 0x8005:
            request, control = fields[1][0], nb.pb_parse(fields[4][0])
            before = self.flags.get(2)
            self.flags |= {k: v[0] for k, v in control.items()}
            self.reply(5, (nb.RPC_RESPONSE,), nb.pb_int(1, request) + nb.pb_int(2, 1)
                       + nb.pb_bytes(5, b"".join(nb.pb_int(k, v) for k, v in self.flags.items())))
            if request == 3:
                self.reply(5, (nb.GYRO,), b"\x07garbled")  # must not end the session
                self.reply(5, (nb.GESTURE,), nb.pb_int(1, 1) + nb.pb_int(2, 5) + nb.pb_int(3, 2)
                           + nb.pb_int(4, 3) + nb.pb_int(5, 1))
                self.reply(5, (nb.GYRO,), nb.pb_int(1, 1) + nb.pb_int(2, 5) + nb.pb_bytes(3, struct.pack("<3h", 1, -2, 3)))
            if self.flags.get(2) and not before:
                for i in range(50):
                    if i not in self.drop:
                        raw = struct.pack("<128H", *(i * 128 + n & 0xFFFF for n in range(128)))
                        self.reply(5, (nb.RAW_EMG,), nb.pb_int(1, i) + nb.pb_int(2, round(i * 7812.5)) + nb.pb_bytes(3, raw))
        elif channel == 0x8006:
            request = fields[1][0]
            self.requests.append(fields)
            emg = b"".join(nb.pb_int(k, v) for k, v in ((1, 2048), (2, 8), (4, 16), (5, 16), (10, 0)))
            # Newer firmware: after a log line the answer comes without words.
            self.reply(6, (nb.BAND_UPDATE,), LOG_LINE)
            self.reply(6, (), nb.pb_int(1, request) + nb.pb_int(2, 1)
                       + nb.pb_bytes(6, nb.pb_int(10, 0) + nb.pb_bytes(42, emg)))
        elif channel == 0x8008:
            self.reply(8, (0x0300C002,))  # the same after an error
            self.reply(8, (), nb.pb_int(1, fields[1][0]) + nb.pb_int(2, 1)
                       + nb.pb_bytes(3, nb.pb_bytes(1, nb.pb_int(1, 88) + nb.pb_int(2, 0) + nb.varint(3 << 3 | 5)
                                                    + struct.pack("<f", 32.45) + nb.pb_int(4, 4357)
                                                    + nb.pb_int(5, (1 << 64) - 14) + nb.pb_int(6, 337940))))


class Sessions(unittest.TestCase):
    def connect(self, scheme, streams, owner=None, trusted=None, drop=(), **options):
        raw = os.urandom(32)
        owner = owner or nb.Owner(raw)
        band = FakeBand(scheme, trusted or nb.point64(owner.private.public_key()), drop=drop)
        if options.pop("pin", None):
            owner.band_public = band.identity.public_key()
        if options.pop("wrong_pin", None):
            owner.band_public = ec.generate_private_key(ec.SECP256R1()).public_key()
        band.start()
        events = []
        try:
            session = nb.run(owner, streams, 0.6, events.append, port=band.port, setup_timeout=10, **options)
        finally:
            band.join(5)
            if band.error:
                raise band.error
        return session, events, band

    def test_streams_on_both_firmware_generations(self):
        for scheme in (3, 26):
            with self.subTest(scheme=scheme):
                session, events, band = self.connect(scheme, ("emg", "gestures", "gyro"), drop=(10, 11),
                                                     on_ready=nb.Session.battery, pin=True)
                kinds = {}
                for event in events:
                    kinds.setdefault(event["type"], []).append(event)
                self.assertEqual((session.scheme, session.band_verified), (scheme, True))
                self.assertEqual(kinds["device"][0]["models"], ["m1", "m2"])
                self.assertEqual(kinds["config"][0]["hand"], "right")
                self.assertEqual((kinds["device"][0]["model"], kinds["device"][0]["protocol"]), ("m1", 2))
                self.assertEqual(kinds["battery"], [{"type": "battery", "percent": 88, "charging": False, "celsius": 32.45,
                                                     "millivolts": 4357, "milliamps": -14, "seconds": 337940}])
                self.assertEqual(kinds["log"][0]["text"], "[00:01] <inf> test: hello")
                gesture = kinds["gesture"][0]
                self.assertEqual((gesture["finger"], gesture["action"], gesture["derived"]), ("index", "tap", "singleTap"))
                self.assertEqual(kinds["gyro"][0]["xyz"], (1, -2, 3))
                self.assertEqual([e["channel"] for e in kinds["skipped"]], [5])
                self.assertEqual(len(kinds["emg"]), 48)
                self.assertEqual(nb.emg_samples(kinds["emg"][1])[0], tuple(range(128, 136)))
                loss = nb.Loss()
                for event in kinds["emg"]:
                    loss.add(event)
                self.assertEqual((loss.seq_missing, loss.time_missing), (2, 2))
                self.assertTrue(session.stop_acknowledged)
                self.assertFalse(any(band.flags.values()), "every stream is off at the end")

    def test_wrong_owner_key(self):
        other = nb.point64(ec.generate_private_key(ec.SECP256R1()).public_key())
        with self.assertRaisesRegex(nb.BandError, "different owner"):
            self.connect(26, ("gestures",), trusted=other)

    def test_impostor_band(self):
        with self.assertRaisesRegex(nb.BandError, "did not verify"):
            self.connect(26, ("gestures",), wrong_pin=True)

    def test_command_line(self):
        raw = os.urandom(32)
        owner = nb.Owner(raw)
        with tempfile.TemporaryDirectory() as folder:
            key, record = Path(folder) / "owner.key", Path(folder) / "captures" / "run.jsonl"
            key.write_bytes(raw)
            command = ["--key", str(key), "--no-adb", "--port"]
            band = FakeBand(26, nb.point64(owner.private.public_key()))
            band.start()
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                code = nb.main([*command, str(band.port), "stream", "emg", "--seconds", "0.5", "--record", str(record)])
            band.join(5)
            self.assertEqual((code, band.error), (0, None))
            self.assertIn("50 batches (800 samples per channel), missing 0 by sequence, 0 by band clock", output.getvalue())
            events = [json.loads(line) for line in record.read_text().splitlines()]
            emg = [e for e in events if e["type"] == "emg"]
            self.assertEqual((len(emg), len(base64.b64decode(emg[0]["raw"]))), (50, 256))

    def test_owner_export(self):
        raw = (12345).to_bytes(32, "big")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "air-gestures-band.json"
            path.write_text(json.dumps({"format": "air-gestures-band", "version": 1,
                                        "owner_key": base64.b64encode(raw).decode()}))
            self.assertEqual(nb.Owner.load(path).private.private_numbers().private_value, 12345)
            path.write_text("{}")
            with self.assertRaises(nb.BandError):
                nb.Owner.load(path)


class Dashboard(unittest.TestCase):
    def test_drive_a_band_from_the_page(self):
        raw = os.urandom(32)
        fake = FakeBand(26, nb.point64(nb.Owner(raw).private.public_key()), chunk=200)
        fake.start()
        with tempfile.TemporaryDirectory() as folder:
            key = Path(folder) / "owner.key"
            key.write_bytes(raw)
            hub = dashboard.Hub(Path(folder) / "captures")
            band = dashboard.Band(hub, key, fake.port, use_adb=False)
            band.start()
            server = dashboard.make_server(hub, band, 0)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_address[1]}"

            def post(name, body, **headers):
                request = urllib.request.Request(f"{base}/api/{name}", json.dumps(body).encode(),
                                                 {"X-Neural-Band": "1", **headers})
                with urllib.request.urlopen(request, timeout=5) as response:
                    return response.status

            stream, seen = urllib.request.urlopen(base + "/events", timeout=5), []

            def until(test):
                """Read on until an event that arrives from now on passes."""
                start, end = len(seen), time.monotonic() + 8
                while time.monotonic() < end:
                    line = stream.readline()
                    if line.startswith(b"data: "):
                        seen.extend(json.loads(line[6:]))
                    if any(map(test, seen[start:])):
                        return
                self.fail(f"not seen; got {[e['type'] for e in seen[start:]]}")

            try:
                for headers in ({"X-Neural-Band": "0"}, {"Host": "evil.example"}):
                    with self.assertRaises(urllib.error.HTTPError) as refused:
                        post("connect", {"on": True}, **headers)
                    self.assertEqual(refused.exception.code, 403)
                    refused.exception.close()
                post("connect", {"on": True})
                until(lambda e: e["type"] == "battery")
                self.assertNotIn("emg", [e["type"] for e in seen])
                post("record", {"on": True, "label": "../fist 1"})
                until(lambda e: e["type"] == "recording")
                post("muscle", {"on": True})
                until(lambda e: e["type"] == "emg" and e["seq"] == 49)
                post("buzz", {})
                until(lambda e: e["type"] == "reply" and e["ok"])
                post("muscle", {"on": False})
                until(lambda e: e["type"] == "streams" and "emg" not in e["on"])
                post("record", {"on": False})
                post("connect", {"on": False})
                self.assertTrue(band.idle.wait(5))
                fake.join(5)
                self.assertIsNone(fake.error)
                self.assertFalse(any(fake.flags.values()), "every stream is off at the end")
                files = list((Path(folder) / "captures").iterdir())
                self.assertEqual([f.name.split("-", 2)[2] for f in files], ["fist-1.jsonl"])
                kinds = [json.loads(line)["type"] for line in files[0].read_text().splitlines()]
                self.assertEqual((kinds[:3], kinds.count("emg")), (["recording", "device", "config"], 50))
            finally:
                band.wanted.clear()
                stream.close()
                server.shutdown()
                server.server_close()
                hub.record(None)


if __name__ == "__main__":
    unittest.main()

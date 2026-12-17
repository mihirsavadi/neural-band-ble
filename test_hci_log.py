"""A made-up snoop log with known numbers. No phone needed."""
import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import hci_log


class Snoop:
    def __init__(self):
        self.data = bytearray(b"btsnoop\0" + struct.pack(">II", 1, 1002))

    def add(self, when, received, kind, body):
        size = len(body) + 1
        self.data += struct.pack(">IIIIq", size, size, int(received), 0, round(when * 1e6) + hci_log.EPOCH_US)
        self.data += bytes([kind]) + body

    def meta(self, when, body):
        self.add(when, True, 4, bytes([0x3E, len(body)]) + body)

    def l2cap(self, when, received, cid, body, piece=251):
        whole = struct.pack("<HH", len(body), cid) + body
        for i in range(0, len(whole), piece):
            part = whole[i:i + piece]
            self.add(when + i / piece * .001, received, 2, struct.pack("<HH", 0x40 | (0x1000 if i else 0x2000), len(part)) + part)


def example(credits=4):
    """2,000 bytes in 4 pieces of 502 every 5th 15 ms slot, and one credit top-up for each message."""
    log = Snoop()
    log.meta(0, struct.pack("<BBHBB6sHHHB", 1, 0, 0x40, 0, 0, bytes(6), 12, 0, 500, 0))
    log.meta(.1, struct.pack("<BHHHHH", 7, 0x40, 251, 2120, 251, 2120))
    log.meta(.2, struct.pack("<BBHBB", 0x0C, 0, 0x40, 2, 2))
    log.meta(.25, struct.pack("<BBHHHHH", 0x23, 0, 0x40, 5, 0, 1, 500))
    log.l2cap(.3, False, 5, struct.pack("<BBH5H", 0x14, 1, 10, 129, 0x50, 8192, 502, credits))
    log.l2cap(.4, True, 5, struct.pack("<BBH5H", 0x15, 1, 10, 0x60, 970, 247, 10, 0))
    for i in range(100):
        start, message = 1 + i * .075, struct.pack("<H", 2006) + bytes(2006)
        for n in range(4):
            log.l2cap(start + n * .002, True, 0x50, message[n * 502:][:502])
        log.l2cap(start + .036, False, 5, struct.pack("<BBHHH", 0x16, 2, 4, 0x50, 4))
    return bytes(log.data)


class HciLog(unittest.TestCase):
    def test_known_numbers(self):
        log = hci_log.Log(example())
        link = log.bands[-1]
        self.assertEqual((link.psm, link.mtu, link.mps, link.peer_mtu), (129, 8192, 502, 970))
        self.assertEqual(({n for _, n in link.messages}, len(link.messages)), ({2006}, 100))
        text = hci_log.report(log)
        for line in ("band sends up to 251 bytes in 2120 us", "radio speed: band sends on 2M", "connected: 15 ms slots, latency 0", "only 1 slot in 5 used",
                     "L2CAP pieces: 502 (100%)", "ms between messages: middle 75", "packets in a used slot: 12 (100%)",
                     "slots from one used slot to the next: 5 (100%)", "0 other links"):
            self.assertIn(line, text)
        blocked = float(text.split("out of credits: ")[1].split("%")[0])
        self.assertAlmostEqual(blocked, 100 * 28 / 75, delta=1)  # the last piece is in 8 ms after the slot starts

    def test_enough_credits(self):
        self.assertIn("band out of credits: 0.0%", hci_log.report(hci_log.Log(example(credits=500))))

    def test_bug_report_and_cut_off_log(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bugreport.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("FS/data/misc/bluetooth/logs/btsnoop_hci.log", example()[:-7])
                archive.writestr("FS/data/misc/bluetooth/logs/btsnoop_hci.log.last", bytes(Snoop().data))
            logs = hci_log.load(path)
        self.assertEqual(len(logs), 1)
        self.assertEqual(len(hci_log.Log(logs[0]).bands), 1)


if __name__ == "__main__":
    unittest.main()

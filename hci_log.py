"""Why is EMG slow? Reads the band's link out of an Android Bluetooth HCI snoop log.

    python hci_log.py bugreport.zip            (or btsnoop_hci.log)

Prints link settings, packet sizes, flow-control credits and packets per slot for the last band
connection in the log. It prints no addresses or keys, but the log itself holds both, for every
Bluetooth device the phone used: keep it private and delete it afterwards. Standard library only.
"""
import argparse
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path

BAND_PSMS = (129, 255)
EPOCH_US = 0x00DCDDB30F2F8000  # btsnoop counts microseconds from year 0
PHY = {1: "1M", 2: "2M", 3: "coded"}


def packets(data):
    """(seconds, received, H4 type, body) for every packet in a btsnoop file."""
    if data[:8] != b"btsnoop\0":
        raise ValueError("not a btsnoop log")
    offset = 16
    while offset + 24 <= len(data):
        _, size, flags, _, stamp = struct.unpack_from(">IIIIq", data, offset)
        offset += 24
        if not 0 < size <= len(data) - offset:
            return  # the log was still being written
        yield (stamp - EPOCH_US) / 1e6, bool(flags & 1), data[offset], data[offset + 1:offset + size]
        offset += size


class Link:
    """One LE connection, and the band's channel on it."""

    def __init__(self):
        self.notes, self.interval = [], None
        self.partial = {}   # received? -> L2CAP bytes so far
        self.pending = None
        self.psm = self.cid = self.mtu = self.mps = self.peer_mtu = self.peer_mps = None
        self.opened, self.credits = None, 0
        self.radio = []     # (time, bytes) of each HCI data packet received
        self.frames = []    # (time, bytes, credits the band has left)
        self.grants = []    # (time, credits given to the band, credits it had left)
        self.messages = []  # (time finished, bytes) of each whole L2CAP message
        self.need = self.got = 0

    def acl(self, when, received, boundary, data):
        if received and self.opened is not None:
            self.radio.append((when, len(data)))
        if boundary == 1:
            if received not in self.partial:
                return
            self.partial[received] += data
        else:
            self.partial[received] = bytearray(data)
        whole = self.partial[received]
        if len(whole) >= 4 and len(whole) >= 4 + struct.unpack_from("<H", whole)[0]:
            size, cid = struct.unpack_from("<HH", whole)
            del self.partial[received]
            body = bytes(whole[4:4 + size])
            if cid == 5:
                self.signal(when, received, body)
            elif received and cid == self.cid:
                self.frame(when, body)

    def signal(self, when, received, body):
        if len(body) < 4:
            return
        code, ident, size = struct.unpack_from("<BBH", body)
        body = body[4:4 + size]
        if code == 0x14 and not received and len(body) >= 10:  # connection request
            psm, cid, mtu, mps, credits = struct.unpack_from("<5H", body)
            self.pending = ident, psm, cid, mtu, mps, credits
        elif code == 0x17 and not received and len(body) >= 10:  # enhanced connection request
            psm, mtu, mps, credits, cid = struct.unpack_from("<5H", body)
            self.pending = ident, psm, cid, mtu, mps, credits
        elif code in (0x15, 0x18) and received and self.pending and self.pending[0] == ident and len(body) >= 8:
            if code == 0x15:
                _, mtu, mps, _, result = struct.unpack_from("<5H", body.ljust(10, b"\0"))
            else:
                mtu, mps, _, result = struct.unpack_from("<4H", body)
            if result == 0 and self.pending[1] in BAND_PSMS:
                _, self.psm, self.cid, self.mtu, self.mps, self.credits = self.pending
                self.peer_mtu, self.peer_mps, self.opened = mtu, mps, when
                self.grants = [(when, self.credits, 0)]
            self.pending = None
        elif code == 0x16 and not received and len(body) >= 4 and self.cid is not None:
            cid, credits = struct.unpack_from("<HH", body)
            if cid == self.cid:
                self.grants.append((when, credits, self.credits))
                self.credits += credits

    def frame(self, when, body):
        self.credits -= 1
        self.frames.append((when, len(body), self.credits))
        if not self.need and len(body) >= 2:
            self.need, self.got = struct.unpack_from("<H", body)[0], -2
        self.got += len(body)
        if self.need and self.got >= self.need:
            self.messages.append((when, self.need))
            self.need = self.got = 0


class Log:
    def __init__(self, data):
        self.links, self.bands, self.others, self.scans = {}, [], [], []
        self.start = None
        for when, received, kind, body in packets(data):
            if self.start is None:
                self.start = when
            self.end = when
            if kind == 2 and len(body) >= 4:
                handle, size = struct.unpack_from("<HH", body)
                link = self.links.setdefault(handle & 0xFFF, Link())
                before = link.opened
                link.acl(when, received, handle >> 12 & 3, body[4:4 + size])
                if link.opened and link.opened != before:
                    self.bands.append(link)
                self.others.append((when, link, len(body) - 4))
            elif kind in (3, 5):
                self.others.append((when, "audio", len(body)))
            elif kind == 4:
                self.event(when, body)
            elif kind == 1 and len(body) >= 4:
                self.command(when, struct.unpack_from("<H", body)[0], body[3:])

    def command(self, when, opcode, body):
        if opcode in (0x200C, 0x2042):  # LE scan on or off
            self.scans.append((when, body[0]))
        elif opcode == 0x2022 and len(body) >= 6:
            handle, octets, micros = struct.unpack_from("<HHH", body)
            self.note(when, handle, f"phone asks to send up to {octets} bytes, {micros} us a packet")
        elif opcode == 0x2013 and len(body) >= 14:
            handle, low, high, latency, _, shortest, longest = struct.unpack_from("<7H", body)
            self.note(when, handle, f"phone asks for {low * 1.25:g}-{high * 1.25:g} ms slots, latency {latency}, "
                                    f"event length {shortest * .625:g}-{longest * .625:g} ms")

    def note(self, when, handle, text, interval=None):
        link = self.links.setdefault(handle & 0xFFF, Link())
        link.notes.append((when, text))
        if interval:
            link.interval = interval

    def event(self, when, body):
        if len(body) >= 6 and body[0] == 0x05:  # disconnected: the handle may be reused
            self.links.pop(struct.unpack_from("<H", body, 3)[0] & 0xFFF, None)
            return
        if len(body) < 4 or body[0] != 0x3E:
            return
        code, body = body[2], body[3:]
        if code in (0x01, 0x0A, 0x29) and len(body) >= 17 and body[0] == 0:
            handle = struct.unpack_from("<H", body, 1)[0] & 0xFFF
            self.links[handle] = Link()
            at = 11 if code == 0x01 else 23
            if len(body) >= at + 4:
                interval, latency = struct.unpack_from("<HH", body, at)
                self.note(when, handle, f"connected: {interval * 1.25:g} ms slots, latency {latency}", interval * .00125)
        elif code == 0x03 and len(body) >= 9:
            status, handle, interval, latency = struct.unpack_from("<BHHH", body)
            if status:
                self.note(when, handle, f"slot change refused ({status:#04x})")
            else:
                self.note(when, handle, f"now {interval * 1.25:g} ms slots, latency {latency}", interval * .00125)
        elif code == 0x07 and len(body) >= 10:
            handle, tx, tx_time, rx, rx_time = struct.unpack_from("<5H", body)
            self.note(when, handle, f"data length: band sends up to {rx} bytes in {rx_time} us, "
                                    f"phone up to {tx} in {tx_time} us")
        elif code == 0x23 and len(body) >= 9:
            status, handle, factor, latency, extra = struct.unpack_from("<BHHHH", body)
            self.note(when, handle, f"subrating: only 1 slot in {factor} used, {extra} more after data, latency {latency}"
                      if not status else f"subrating refused ({status:#04x})")
        elif code == 0x0C and len(body) >= 5:
            status, handle, tx, rx = struct.unpack_from("<BHBB", body)
            self.note(when, handle, f"radio speed: band sends on {PHY.get(rx, rx)}, phone on {PHY.get(tx, tx)}"
                      if not status else f"radio speed change refused ({status:#04x})")


def spread(values):
    values = sorted(values)
    if not values:
        return "none"
    pick = lambda share: values[min(len(values) - 1, int(share * len(values)))]
    return f"middle {pick(.5):g}, 90% under {pick(.9):g}, most {values[-1]:g}"


def common(values, unit=""):
    total = len(values)
    return ", ".join(f"{v}{unit} ({100 * n / total:.0f}%)" for v, n in Counter(values).most_common(6))


def slots(times, interval):
    """Slot number of each time. Slots are cut where the fewest packets arrive."""
    step = interval / 15
    bins = Counter(int((t % interval) / step) % 15 for t in times)
    cut = min(range(15), key=lambda b: sum(bins[(b + d) % 15] for d in (-1, 0, 1))) * step + step / 2
    return [int((t - cut) // interval) for t in times]


def report(log, skip=2.0):
    if not log.bands:
        return "no band channel in this log (was Bluetooth restarted after turning the log on?)"
    link = log.bands[-1]
    if not link.frames:
        return "the band's channel opened, but no data followed (is the log set to Enabled, not Filtered?)"
    last = link.frames[-1][0]
    first = min(link.opened + skip, (link.opened + last) / 2)  # login and the first burst aren't typical
    out = [f"Band channel {link.psm}, open {last - link.opened:.1f} s. Figures skip the first {first - link.opened:.1f} s.", "",
           "LINK (seconds from channel opening)"]
    out += [f"  {when - link.opened:+7.2f}  {text}" for when, text in link.notes]
    out += [f"  phone accepts messages up to {link.mtu} bytes, in pieces up to {link.mps}; band {link.peer_mtu} and {link.peer_mps}"]

    radio = [(t, n) for t, n in link.radio if t >= first]
    frames = [f for f in link.frames if f[0] >= first]
    messages = [m for m in link.messages if m[0] >= first]
    seconds = max(last - first, 1e-9)
    out += ["", "PACKETS FROM THE BAND",
            f"  {sum(n for _, n in radio) / seconds / 1000:.1f} kB/s (full EMG needs about 36)",
            f"  radio packet sizes: {common([n for _, n in radio])}",
            f"  L2CAP pieces: {common([n for _, n, _ in frames])}",
            f"  L2CAP messages: {common([n for _, n in messages]) if messages else 'none'}",
            f"  ms between messages: {spread([round((b[0] - a[0]) * 1000, 1) for a, b in zip(messages, messages[1:])])}"]

    # How long the band sat with no credits, so was not allowed to send
    changes = sorted([(t, left) for t, _, left in link.frames] + [(t, left + n) for t, n, left in link.grants])
    blocked = sum(min(b[0], last) - max(a[0], first) for a, b in zip(changes, changes[1:])
                  if a[1] <= 0 and b[0] > first)
    grants = [g for g in link.grants[1:] if g[0] >= first]
    out += ["", "CREDITS (each lets the band send one L2CAP piece)",
            f"  at the start: {link.grants[0][1]}",
            f"  left after each piece: fewest {min(f[2] for f in frames)}, {spread([f[2] for f in frames])}",
            f"  top-ups: {len(grants)}, of {common([n for _, n, _ in grants]) if grants else 'nothing'}",
            f"  band out of credits: {100 * blocked / seconds:.1f}% of the time"]

    if link.interval and radio:
        numbers = slots([t for t, _ in radio], link.interval)
        per_slot, total = Counter(numbers), max(numbers) - min(numbers) + 1
        size = Counter()
        for number, (_, n) in zip(numbers, radio):
            size[number] += n
        used = sorted(per_slot)
        out += ["", f"SLOTS ({link.interval * 1000:g} ms each; from arrival times, so approximate)",
                f"  with data: {len(used)} of {total} ({100 * len(used) / total:.0f}%)",
                f"  packets in a used slot: {common(list(per_slot.values()))}",
                f"  bytes in a used slot: {spread(size.values())}",
                f"  slots from one used slot to the next: {common([b - a for a, b in zip(used, used[1:])])}"]

    other = Counter()
    for when, who, size in log.others:
        if first <= when <= last and who is not link:
            other[who if who == "audio" else id(who)] += size
    scanning, was, on = 0.0, first, 0
    for when, now in log.scans + [(last, 0)]:
        when = min(max(when, first), last)
        scanning += (when - was) * bool(on)
        was, on = when, now
    out += ["", "OTHER BLUETOOTH USE AT THE SAME TIME",
            f"  {sum(1 for k in other if k != 'audio')} other links with data, {sum(other.values()) / seconds / 1000:.1f} kB/s"
            + (", including audio" if "audio" in other else ""),
            f"  phone scanning: {100 * scanning / seconds:.0f}% of the time"]
    return "\n".join(out)


def load(path):
    """Every btsnoop log in a bug report, oldest first, or the one file."""
    if not zipfile.is_zipfile(path):
        return [Path(path).read_bytes()]
    with zipfile.ZipFile(path) as archive:
        logs = [archive.read(n) for n in archive.namelist()
                if "btsnoop" in n.lower() and not n.endswith("/")]
    return sorted((d for d in logs if d[:8] == b"btsnoop\0" and len(d) > 40),
                  key=lambda d: struct.unpack_from(">q", d, 32)[0])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read the band's link out of an Android HCI snoop log.")
    parser.add_argument("log", type=Path, help="btsnoop_hci.log, or a bug report .zip holding one")
    parser.add_argument("--skip", type=float, default=2.0, help="seconds to leave out at the start (default 2)")
    args = parser.parse_args(argv)
    logs = [Log(data) for data in load(args.log)]
    if not logs:
        print("no Bluetooth log in there", file=sys.stderr)
        return 1
    print(report(next((log for log in reversed(logs) if log.bands), logs[-1]), args.skip))
    return 0


if __name__ == "__main__":
    sys.exit(main())

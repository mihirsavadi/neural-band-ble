"""Live dashboard: python dashboard.py --open   (standard library only, works offline)

Browser <== server-sent events / POST ==> this server <== neural_band.run ==> bridge <== band
"""
import argparse
import json
import re
import sys
import threading
import time
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import neural_band as nb

PAGE = Path(__file__).with_name("dashboard.html")
CAPTURES = Path.home() / ".neural-band" / "captures"
MOTION = ("gestures", "gyro", "quat")
BRIDGE_ACTIVITY = "com.neuralbandble.bridge/.MainActivity"


class Hub:
    """Fans events out to browsers and the recording; remembers what a new browser must know."""

    def __init__(self, captures=CAPTURES):
        self.lock = threading.Condition()
        self.clients, self.state, self.captures = [], {}, captures
        self.file = None

    def publish(self, event):
        event = nb.jsonable(event)
        with self.lock:
            if event["type"] in ("status", "device", "config", "battery", "streams", "recording"):
                self.state[event["type"]] = event
            elif self.file is not None:
                self.file.write(json.dumps({"host": time.monotonic(), **event}) + "\n")
            for queue in self.clients:
                queue.append(event)
            self.lock.notify_all()

    def subscribe(self):
        with self.lock:
            queue = deque(self.state.values(), maxlen=5000)  # a stalled browser loses old data only
            self.clients.append(queue)
            return queue

    def unsubscribe(self, queue):
        with self.lock:
            self.clients = [client for client in self.clients if client is not queue]

    def take(self, queue, timeout):
        with self.lock:
            if not queue:
                self.lock.wait(timeout)
            events = list(queue)
            queue.clear()
            return events

    def record(self, label=None):
        """Start (a label, may be empty) or stop (None) a recording."""
        with self.lock:
            if self.file is not None:
                self.file.close()
                self.file = None
            path = ""
            if label is not None:
                name = re.sub(r"[^A-Za-z0-9_-]+", "-", label).strip("-")[:60]
                self.captures.mkdir(parents=True, exist_ok=True)
                target = self.captures / f"{time.strftime('%Y%m%d-%H%M%S')}{'-' + name if name else ''}.jsonl"
                self.file = target.open("x", encoding="utf-8")
                self.file.write(json.dumps({"type": "recording", "label": label}) + "\n")
                for kind in ("device", "config"):
                    if kind in self.state:
                        self.file.write(json.dumps(self.state[kind]) + "\n")
                path = str(target)
        self.publish({"type": "recording", "path": path})


class Band(threading.Thread):
    """Keeps the band connected while `wanted`, and runs the page's commands in between."""

    def __init__(self, hub, key, port=nb.BRIDGE_PORT, use_adb=True):
        super().__init__(daemon=True)
        self.hub, self.key, self.port, self.use_adb = hub, key, port, use_adb
        self.wanted, self.idle = threading.Event(), threading.Event()
        self.idle.set()
        self.commands, self.streams = deque(), MOTION
        self.battery_at = 0.0
        self.status("off", "Not connected")

    def status(self, phase, text):
        self.hub.publish({"type": "status", "phase": phase, "text": text})

    def set_streams(self, streams):
        self.streams = streams
        self.commands.append(lambda session: session.set_streams(streams))

    def buzz(self):
        self.commands.append(lambda session: session.buzz())

    def _poll(self, session):
        if not self.wanted.is_set():
            return None
        if session is None:
            return b""
        out = b""
        while self.commands:
            try:
                out += self.commands.popleft()(session)
            except nb.BandError as error:
                self.hub.publish({"type": "notice", "text": str(error)})
        if time.monotonic() > self.battery_at:
            self.battery_at = time.monotonic() + 60
            out += session.battery()
        return out

    def _on_event(self, event):
        if event["type"] == "streams":
            self.status("live", "Connected")
        self.hub.publish(event)

    def _connect(self):
        owner = nb.Owner.load(self.key)
        if self.use_adb:
            error = nb.adb_forward(self.port)
            if error:
                raise nb.BandError("Phone not found over USB. Plug it in with USB debugging on "
                                   f"({error.splitlines()[-1]})")
            nb.adb("shell", "am", "start", "-n", BRIDGE_ACTIVITY)
        self.commands.clear()
        self.battery_at = 0.0
        nb.run(owner, self.streams, float("inf"), self._on_event, port=self.port, poll=self._poll,
               on_status=lambda text: self.wanted.is_set() and self.status("connecting", text))

    def run(self):
        while True:
            self.wanted.wait()
            self.idle.clear()
            self.status("connecting", "Connecting to the phone")
            problem = ""
            try:
                self._connect()
            except (nb.BandError, OSError, ValueError) as error:
                problem = str(error)
            if self.wanted.is_set():
                self.status("retrying", f"{problem or 'The link closed'}. Trying again.")
                for _ in range(30):
                    if self.wanted.is_set():
                        time.sleep(0.1)
            if not self.wanted.is_set():
                self.status("off", "Not connected")
                self.idle.set()


def replay(hub, path):
    """Plays a recording in a loop, at its own speed."""
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    events = [e for e in events if e["type"] not in ("status", "streams", "recording", "rssi")]
    timed = [e for e in events if "host" in e]
    if not timed:
        raise SystemExit(f"nothing to replay in {path}")
    hub.publish({"type": "status", "phase": "replay", "text": f"Replaying {path.name}, not live"})
    hub.publish({"type": "streams", "on": sorted({"gestures" if e["type"] == "gesture" else e["type"]
                                                  for e in timed if "seq" in e})})

    def play():
        while True:
            start, first = time.monotonic(), timed[0]["host"]
            for event in events:
                wait = event.get("host", first) - first - (time.monotonic() - start)
                if wait > 0:
                    time.sleep(wait)
                hub.publish({k: v for k, v in event.items() if k != "host"})

    threading.Thread(target=play, daemon=True).start()


def make_server(hub, band, port):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def answer(self, code, body=b"", kind="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def ours(self):
            # Other web pages must not read the stream or drive the band (DNS rebinding).
            port = self.server.server_address[1]
            return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def do_GET(self):
            if not self.ours():
                return self.answer(403)
            if self.path == "/":
                return self.answer(200, PAGE.read_bytes(), "text/html; charset=utf-8")
            if self.path != "/events":
                return self.answer(404)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            queue = hub.subscribe()
            try:
                while True:
                    events = hub.take(queue, 5)
                    self.wfile.write(b"data: " + json.dumps(events).encode() + b"\n\n")
                    self.wfile.flush()
                    time.sleep(0.02)  # batch: about 50 updates a second at most
            except OSError:
                pass
            finally:
                hub.unsubscribe(queue)

        def do_POST(self):
            # Read the body even when refusing: closing with it unread can reset the connection.
            size = self.headers.get("Content-Length", "0")
            data = self.rfile.read(int(size)) if size.isdecimal() and int(size) < 10000 else b""
            # The header can't be sent cross-site without a preflight, which this server refuses.
            if not self.ours() or self.headers.get("X-Neural-Band") != "1":
                return self.answer(403)
            try:
                body = json.loads(data) if data else {}
                name = self.path.removeprefix("/api/")
                if name == "record":
                    hub.record(str(body.get("label", "")) if body["on"] else None)
                elif band is None:
                    return self.answer(409, b'{"error":"This is a replay, so there is no band to control."}')
                elif name == "connect":
                    band.wanted.set() if body["on"] else band.wanted.clear()
                elif name == "muscle":
                    band.set_streams((*MOTION, "emg") if body["on"] else MOTION)
                elif name == "buzz":
                    band.buzz()
                else:
                    return self.answer(404)
            except (ValueError, KeyError, TypeError, AttributeError, OSError) as error:
                return self.answer(400, json.dumps({"error": str(error)}).encode())
            self.answer(200, b"{}")

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="Neural Band live dashboard")
    parser.add_argument("--port", type=int, default=8445)
    parser.add_argument("--key", type=Path, default=nb.DEFAULT_KEY)
    parser.add_argument("--replay", type=Path, help="play a recording instead of a live band")
    parser.add_argument("--open", action="store_true", help="open the browser")
    args = parser.parse_args(argv)
    hub = Hub()
    band = None if args.replay else Band(hub, args.key)
    try:
        server = make_server(hub, band, args.port)
    except OSError as error:
        print(f"error: port {args.port} is taken; is the dashboard already running? ({error})", file=sys.stderr)
        return 1
    if band:
        band.start()
    else:
        replay(hub, args.replay)
    url = f"http://localhost:{args.port}"
    print(f"Dashboard: {url}\nPress Ctrl+C here to stop.", flush=True)
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if band:
            band.wanted.clear()
            band.idle.wait(6)  # let it turn the band's streams off
        hub.record(None)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Prototype: let an unmodified Rex client use one ShellGuard shell.

    rex client -> local Unix socket -> this process -> sg -> sgd

This process speaks the small part of Rex's API that one terminal needs and
drives the shell with `sg --json`. `sgd` and the ShellGuard protocol are
unchanged. See README.md for what it leaves out.
"""
import argparse, base64, hashlib, json, os, re, secrets, signal, socket
import struct, subprocess, sys, tempfile, threading, time, unicodedata, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SNAPSHOT = open(f"{HERE}/blank-80x24.snapshot", "rb").read()
METHODS = json.load(open(f"{HERE}/methods.json"))["methods"]
REVISION, GRACE, KEEP, MAX = 64, 60, 4 << 20, 1 << 20
TERMINAL = "com.superlogical.terminal"


class Refused(Exception):
    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.body = {"code": code, "message": message, "status": status}


def log(*text):
    print("rex-bridge:", *text, file=sys.stderr, flush=True)


# ---- The ShellGuard side -------------------------------------------------

class Shell:
    """One named shell, driven with `sg --json`. Only this process attaches."""

    def __init__(self, sg, name, host, resume, history, size=(80, 24)):
        self.sg, self.name, self.host, self.size, self.history = sg, name, host, size, history
        self.lock, self.writing = threading.RLock(), threading.Lock()
        self.streams, self.listeners = set(), set()
        self.frame, self.exit, self.up, self.stopping = b"", None, False, False
        self.generation, self.first, self.end, self.rows = 0, 0, 0, {}
        self.proc = None
        self.started = threading.Event()
        threading.Thread(target=self.run, args=(resume,), daemon=True).start()

    def run(self, resume):
        waited = 0
        while not self.stopping:
            ended, errors = self.attach(resume)
            if self.stopping:
                return
            if ended:
                return self.finish(0)
            if self.started.is_set():
                resume = True
            # After a lost sg the server holds the old attachment for a short
            # quiet period. Retry only a resume, and never start a second
            # shell in place of one that cannot be resumed.
            if resume and waited < 60:
                log("lost the shell, resuming:", *errors.strip().splitlines()[-1:])
                waited += 1
                time.sleep(1)
                continue
            log("cannot attach:", errors.strip())
            return self.finish(1)

    def attach(self, resume):
        errors, ended = tempfile.TemporaryFile(), False
        args = [*self.sg, "--json", "--size", "%dx%d" % self.size, "--scrollback-lines", str(self.history),
                *(["-r"] if resume else []), "-S", self.name, self.host]
        proc = self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                            start_new_session=True)
        for line in proc.stdout:
            event = json.loads(line)
            kind = event["type"]
            with self.lock:
                if kind == "attached":
                    self.up = True
                elif kind == "screen":
                    self.frame = event["data"].encode()
                    self.started.set()
                elif kind == "resized":
                    self.size = event["cols"], event["rows"]
                elif kind == "scrollback":
                    if event["generation"] != self.generation:
                        self.rows = {}
                    self.generation, self.first, self.end = event["generation"], event["first"], event["end"]
                    self.rows.update((row["id"], row["text"]) for row in event["rows"])
                    self.rows = {i: text for i, text in self.rows.items() if i >= self.first}
                elif kind == "ended":
                    ended = event["reason"] == "closed"
                for stream in self.streams:
                    stream.cond.notify_all()
        proc.wait()
        with self.lock:
            # A new attachment numbers its rows from a new generation.
            self.up, self.generation, self.first, self.end, self.rows = False, 0, 0, 0, {}
        errors.seek(0)
        return ended, errors.read().decode("utf8", "replace")

    def finish(self, code):
        with self.lock:
            self.exit = code
            self.started.set()
            for stream in self.streams:
                stream.cond.notify_all()
            for connection in list(self.listeners):
                connection.block_event("child_exited", {"exit_code": code})

    def send(self, *lines):
        # Never hold the state lock here. A full pipe waits for sg, and sg
        # can be waiting for this process to read its output.
        with self.writing:
            if self.exit is not None:
                raise Refused("conflict", "the shell has ended", 409)
            try:
                if not self.up:
                    raise OSError
                for line in lines:
                    self.proc.stdin.write(json.dumps(line).encode() + b"\n")
                self.proc.stdin.flush()
            except OSError:
                # Refuse instead of queueing. Late input must not reach a
                # program that has moved on.
                raise Refused("conflict", "ShellGuard is reconnecting, input was not sent", 409)

    def write(self, text):
        self.send(*({"type": "keys", "data": text[i:i + 4096]} for i in range(0, len(text), 4096)))
        return len(text.encode())

    def resize(self, columns, rows):
        if not (1 <= columns <= 65535 and 1 <= rows <= 65535):
            raise Refused("bad_request", "invalid terminal size")
        # sg applies its limits and reports the actual size.
        self.send({"type": "resize", "cols": columns, "rows": rows})

    def complete(self, start):
        """Rows from start to the live screen, if none is still in transit."""
        rows = [self.rows.get(i) for i in range(max(start, self.first), self.end)]
        return None if None in rows else rows

    def stop(self):
        """Detach, so the shell keeps running on the server."""
        self.stopping = True
        try:
            self.send({"type": "detach"})
        except Refused:
            pass
        if self.proc:
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def cells(char):
    return 0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in "WF" else 1


def scroll_off(rows, columns, height):
    """Move plain rows into a terminal's own scrollback, oldest first."""
    lines = []
    for row in rows:
        line, width = "", 0
        for char in row:
            if width + cells(char) > columns:
                lines.append(line)
                line, width = "", 0
            line, width = line + char, width + cells(char)
        lines.append(line)
    out = ""
    for i in range(0, len(lines), height):
        part = lines[i:i + height]
        out += "\x1b[m\x1b[H\x1b[J" + "\r\n".join(part) + f"\x1b[{height};1H" + "\n" * len(part)
    return out.encode()


def screen(frame, columns, rows):
    """Draw one validated image. Supports only sg's repaint grammar."""
    grid = [[None] * columns for _ in range(rows)]
    x = y = 0
    saved = (0, 0)
    text = re.sub(r"\x1b[=>]|\x1b\[\?\d+[hl]", "", frame.decode())
    for m in re.finditer(r"\x1b\[([\d;]*)([A-Za-z])|\x1b([78])|([\r\n\b])|(.)", text, re.S):
        args, op, mark, control, char = m.groups()
        if op:
            n = [int(v) for v in args.split(";") if v] or [1]
            if op == "H":
                y, x = (n + [1])[:2]
                y, x = min(y, rows) - 1, min(x, columns) - 1
            elif op == "J":
                for row in grid[y:]:
                    row[:] = [None] * columns
            elif op == "K":
                grid[y][x:] = [None] * (columns - min(x, columns))
            elif op == "C":
                x = min(x + n[0], columns - 1)
            elif op == "X":
                for i in range(min(x, columns - 1), min(x + n[0], columns)):
                    grid[y][i] = None
        elif mark:
            if mark == "7":
                saved = x, y
            else:
                x, y = saved
        elif control == "\r":
            x = 0
        elif control == "\n":
            y = min(y + 1, rows - 1)
        elif control == "\b":
            x = max(min(x, columns) - 1, 0)
        elif unicodedata.combining(char):
            if x:
                grid[y][x - 1] = (grid[y][x - 1] or "") + char
        else:
            width = cells(char)
            if x + width > columns:
                x, y = 0, min(y + 1, rows - 1)
            grid[y][x] = char
            if width == 2:
                grid[y][x + 1] = ""
            x += width
    # Keep spaces the program wrote and drop cells it never touched.
    lines = []
    for row in grid:
        end = max((i + 1 for i, cell in enumerate(row) if cell is not None), default=0)
        lines.append("".join(" " if cell is None else cell for cell in row[:end]))
    while len(lines) > y + 1 and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


# ---- The Rex terminal stream ----------------------------------------------

class Stream:
    """The bytes one Rex client has been promised, and what it still needs.

    Every image replaces the one before it. A slow or absent client therefore
    owes nothing but the newest image. Bytes already sent stay available until
    the limit, because a resume continues from an exact count.
    """

    def __init__(self, shell):
        self.shell, self.nonce = shell, secrets.randbelow((1 << 63) - 1) + 1
        self.cond = threading.Condition(shell.lock)
        self.sent, self.base, self.owner = bytearray(SNAPSHOT), 0, None
        # What the bytes in `sent` leave on the client's terminal.
        self.size, self.frame, self.generation, self.next, self.done = None, None, 0, 0, False
        self.away = time.monotonic()
        self.token = secrets.token_bytes(16)

    def message(self, body):
        return f"\x1b_rex1;{self.nonce};{json.dumps(body, separators=(',', ':'))}\x1b\\".encode()

    def fill(self):
        """Append whatever brings the client's terminal up to date."""
        shell = self.shell
        if self.size != shell.size:
            self.size, self.frame = shell.size, None
            self.sent += self.message({
                "type": "resize", "cols": self.size[0], "rows": self.size[1],
                "cell_width_px": 0, "cell_height_px": 0, "owner": None})
        if self.generation != shell.generation and shell.generation:
            # A clear, a resize or a full-screen program replaced the history.
            rows = shell.complete(0)
            if rows is not None:
                self.sent += b"\x1b[3J"
                self.generation, self.next = shell.generation, 0
        if self.generation == shell.generation and self.next < shell.end:
            rows = shell.complete(self.next)
            if rows is not None:
                self.sent += scroll_off(rows, *self.size)
                self.next, self.frame = shell.end, None
        if self.frame != shell.frame:
            self.frame = shell.frame
            self.sent += self.frame
        if shell.exit is not None and not self.done:
            self.done = True
            self.sent += self.message({"type": "child_exited", "exit_code": shell.exit})
        if len(self.sent) > KEEP:
            cut = len(self.sent) - KEEP // 2
            del self.sent[:cut]
            self.base += cut

    def serve(self, ws, at):
        ws.send(b"\x81" + self.token + bytes(3) + struct.pack("<IQ", GRACE * 1000, self.nonce), 2)
        threading.Thread(target=self.drain, args=(ws,), daemon=True).start()
        try:
            while True:
                with self.cond:
                    if self.owner is not ws:
                        return
                    if at == self.base + len(self.sent):
                        self.fill()
                    if at < self.base:
                        return ws.close(1013, "data reconnect required")
                    chunk = bytes(self.sent[at - self.base:at - self.base + 65536])
                    if not chunk:
                        self.cond.wait(5)
                        continue
                ws.send(chunk, 2)
                at += len(chunk)
        except OSError:
            pass
        finally:
            with self.cond:
                if self.owner is ws:
                    self.owner, self.away = None, time.monotonic()

    def drain(self, ws):
        # A client sends nothing after the handshake. Reading answers pings
        # and notices when it goes away.
        try:
            while True:
                ws.recv()
        except (OSError, EOFError):
            pass
        with self.cond:
            if self.owner is ws:
                self.owner, self.away = None, time.monotonic()
            self.cond.notify_all()


# ---- The Rex control API --------------------------------------------------

class WebSocket:
    def __init__(self, sock):
        self.sock, self.buf, self.lock = sock, b"", threading.Lock()

    def more(self):
        data = self.sock.recv(1 << 16)
        if not data:
            raise EOFError
        self.buf += data

    def take(self, n):
        while len(self.buf) < n:
            self.more()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def accept(self):
        while b"\r\n\r\n" not in self.buf:
            self.more()
            if len(self.buf) > 16384:
                raise EOFError
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        first, *rest = head.decode("latin1").split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, v in (h.split(":", 1) for h in rest if ":" in h)}
        path = first.split(" ")[1]
        proto = headers.get("sec-websocket-protocol", "")
        want = {"/api/control": "rex.control.v1", "/api/data": "rex.data.terminal.v1"}.get(path)
        if "sec-websocket-key" not in headers or want is None or want not in [p.strip() for p in proto.split(",")]:
            self.sock.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            raise EOFError
        key = hashlib.sha1((headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode())
        self.sock.sendall((
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {base64.b64encode(key.digest()).decode()}\r\n"
            f"Sec-WebSocket-Protocol: {want}\r\n\r\n").encode())
        return path

    def send(self, data, op=1):
        n = len(data)
        size = bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else b"\x7f" + struct.pack(">Q", n)
        with self.lock:
            self.sock.sendall(bytes([0x80 | op]) + size + data)

    def recv(self):
        out = b""
        while True:
            a, b = self.take(2)
            n, op = b & 127, a & 15
            if n == 126:
                n = struct.unpack(">H", self.take(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.take(8))[0]
            if not b & 128 or a & 0x70 or n + len(out) > MAX:
                raise EOFError
            mask, data = self.take(4), self.take(n)
            data = (int.from_bytes(data, "big") ^ int.from_bytes((mask * (n // 4 + 1))[:n], "big")).to_bytes(n, "big")
            if op == 8:
                self.send(data[:2], 8)
                raise EOFError
            if op == 9:
                self.send(data, 10)
            elif op in (0, 1, 2):
                out += data
                if a & 128:
                    return out

    def close(self, status, reason):
        self.send(struct.pack(">H", status) + reason.encode(), 8)


KEYS = {"enter": "\r", "tab": "\t", "escape": "\x1b", "backspace": "\x7f", "space": " ", "delete": "\x1b[3~",
        "home": "\x1b[H", "end": "\x1b[F", "page_up": "\x1b[5~", "page_down": "\x1b[6~", "insert": "\x1b[2~"}
ARROWS = {"up": "A", "down": "B", "right": "C", "left": "D"}


def encode_key(name, mods, frame):
    name = name.lower().removeprefix("arrow_")
    if name in ARROWS:
        out = ("\x1bO" if b"\x1b[?1h" in frame[-20:] else "\x1b[") + ARROWS[name]
    elif name in KEYS:
        out = KEYS[name]
    elif len(name) == 1:
        out = name.upper() if "shift" in mods else name
    else:
        raise Refused("not_supported", f"this prototype cannot send the key {name!r}")
    if "ctrl" in mods:
        if len(out) != 1 or not 0x40 <= ord(out.upper()) <= 0x5F:
            raise Refused("not_supported", f"this prototype cannot send ctrl+{name}")
        out = chr(ord(out.upper()) & 0x1F)
    return ("\x1b" if "alt" in mods else "") + out


class Bridge:
    def __init__(self, shell, label, path):
        self.shell, self.label, self.path = shell, label, path
        self.tickets, self.streams = {}, {}
        self.started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        make = lambda kind: str(uuid.uuid5(uuid.NAMESPACE_URL, f"shellguard:{kind}:{shell.host}:{shell.name}"))
        self.ids = {k: f"{k}:{make(k)}" for k in ("session", "window", "layer", "block")}
        self.host_id, self.instance = make("host"), str(uuid.uuid4())
        self.block = {"block_id": self.ids["block"], "label": "shell", "creator_name": TERMINAL,
                      "flavor": f"{TERMINAL}.shell", "host_id": self.host_id, "ui": ["terminal"]}
        self.placed = {**self.block, "placement": "placed",
                       "window_id": self.ids["window"], "layer_id": self.ids["layer"]}

    def session(self):
        return {"session_id": self.ids["session"], "label": self.label}

    def view(self):
        block = self.ids["block"]
        return {"revision": 1, **self.session(), "active_window_id": self.ids["window"], "windows": [{
            "window_id": self.ids["window"], "label": self.label, "focused_block_id": block,
            "layers": [{"layer_id": self.ids["layer"], "kind": "tiled", "bounds": [0, 0, 1, 1],
                        "layout": {"rect": [0, 0, 1, 1], "block_id": block}, "blocks": [self.block]}]}]}

    def status(self):
        return {"pid": os.getpid(), "instance_id": self.instance, "host_id": self.host_id,
                "started_at": self.started, "exit_empty": False, "session_count": 1,
                "tailscale": {"state": "disabled", "allow_tailnet_members": False}, "pairing": {"state": "off"},
                "api_revision": REVISION, "config": {"generation": 1, "hash": ""}, "listeners": [{
                    "endpoint": f"unix://{self.path}", "addresses": [self.path], "transport": "unix",
                    "admission": "peer_credentials", "primary": True}]}

    def handle(self, sock):
        ws = WebSocket(sock)
        try:
            if ws.accept() == "/api/control":
                Control(self, ws).run()
            else:
                self.data(ws)
        except (EOFError, OSError):
            pass
        finally:
            sock.close()

    def data(self, ws):
        hello = ws.recv()
        with self.shell.lock:
            now = time.monotonic()
            for stream in [s for s in self.streams.values() if not s.owner and now - s.away > GRACE]:
                self.drop(stream)
            self.tickets = {t: end for t, end in self.tickets.items() if end > now}
            reason, at = 5, 0
            if hello[:1] == b"\x01" and len(hello) >= 17:
                if self.tickets.pop(hello[1:17], None) is None:
                    reason = 1
                else:
                    reason, stream = 0, Stream(self.shell)
                    self.shell.streams.add(stream)
            elif hello[:1] == b"\x02" and len(hello) >= 25:
                stream, at = self.streams.get(hello[1:17]), struct.unpack("<Q", hello[17:25])[0]
                reason = 1 if not stream else 5 if at > stream.base + len(stream.sent) else 3 if at < stream.base else 0
                if stream:
                    del self.streams[hello[1:17]]
                    if reason:
                        self.shell.streams.discard(stream)
            if reason:
                return ws.send(bytes([0x82, reason]), 2)
            old, stream.owner = stream.owner, ws
            stream.token = secrets.token_bytes(16)
            self.streams[stream.token] = stream
            stream.cond.notify_all()
        if old:
            old.sock.shutdown(socket.SHUT_RDWR)
        stream.serve(ws, at)

    def drop(self, stream):
        self.shell.streams.discard(stream)
        self.streams.pop(stream.token, None)


class Control:
    def __init__(self, bridge, ws):
        self.bridge, self.shell, self.ws = bridge, bridge.shell, ws
        self.id, self.seq, self.attached, self.lock = f"client:{uuid.uuid4()}", 0, False, threading.RLock()
        uid = os.getuid()
        self.principal = {"kind": "peer", "transport": "unix", "display": f"uid {uid}", "remote_addr": "@",
                          "uid": uid, "gid": os.getgid()}

    def send(self, body):
        self.ws.send(json.dumps(body, separators=(",", ":")).encode())

    def event(self, body):
        with self.lock:
            self.seq += 1
            self.send({"type": "event", "seq": self.seq, "payload": {"type": "session_event", "payload": {
                "session_id": self.bridge.ids["session"], "event": body}}})

    def block_event(self, name, payload):
        try:
            self.event({"type": "block_event", "payload": {
                "block_id": self.bridge.ids["block"], "event": name, "payload": payload}})
        except OSError:
            pass

    def run(self):
        hello = json.loads(self.ws.recv())
        if hello.get("type") != "hello":
            raise EOFError
        self.info = hello.get("client", {})
        self.send({"type": "welcome", "protocol": "rex.control.v1", "limits": {"max_message_bytes": MAX},
                   "client": {"id": self.id, "reconnect_token": secrets.token_urlsafe(16)},
                   "features": [], "api_revision": REVISION, "api_server_revision": REVISION})
        try:
            while True:
                request = json.loads(self.ws.recv())
                method, payload = request.get("method", ""), request.get("payload") or {}
                reply = {"type": "response", "id": request.get("id"), "seq": 0}
                try:
                    reply["payload"] = self.call(method, payload)
                except Refused as error:
                    log("refused", method, "-", error)
                    reply["error"] = error.body
                except (KeyError, TypeError, ValueError) as error:
                    reply["error"] = Refused("bad_request", f"{method}: {error!r}").body
                with self.lock:
                    reply["seq"] = self.seq
                    self.send(reply)
        finally:
            with self.shell.lock:
                self.shell.listeners.discard(self)

    def attach(self):
        self.attached = True
        with self.shell.lock:
            self.shell.listeners.add(self)

    def call(self, method, p):
        b = self.bridge
        for key in ("session", "block"):
            if p.get(f"{key}_id", b.ids[key]) != b.ids[key]:
                raise Refused("session_not_found" if key == "session" else "not_found", f"no such {key}", 404)
        if method == "server.status":
            return b.status()
        if method == "server.version":
            return {"rex_version": "shellguard-bridge", "platform": "linux", "commit": "", "built_at": b.started,
                    "dirty": False, "api_revision": REVISION}
        if method == "server.whoami":
            return {"principal": self.principal, "account": b.shell.host}
        if method == "session.list":
            return {"sessions": [b.session()]}
        if method == "session.attach":
            self.attach()
            return {"client_id": self.id, "view": b.view()}
        if method == "session.attach_all":
            return {"sessions": [b.session()]}
        if method == "session.bootstrap":
            self.attach()
            here = {"session": b.session(), "view": b.view()}
            if p.get("data_tickets"):
                here["data_tickets"] = [
                    {"block_id": b.ids["block"], "data_ref_id": want["data_ref_id"], **self.ticket()}
                    for want in p["data_tickets"] if want["creator_name"] == TERMINAL]
            out = {"client_id": self.id, "server_status": b.status(), "attach_all": {"sessions": [b.session()]},
                   "selected_session": here}
            if p.get("attach_session_ids") is not None:
                out["selected_session"] = None
                out["attached_sessions"] = [here] if b.ids["session"] in p["attach_session_ids"] else []
            return out
        if method == "session.detach":
            self.attached = False
            return {}
        if method == "session.view":
            return b.view()
        if method == "session.list_blocks":
            return {"blocks": [b.placed]}
        if method == "session.describe_block":
            return {"block": b.placed, "api": {"events": {}, "methods": METHODS}}
        if method == "target.resolve":
            return {"results": [self.resolve(q, p.get("kinds") or [], p.get("scope") or {}) for q in p["queries"]]}
        if method == "client.list":
            return {"clients": [{"client_id": self.id, "info": self.info, "principal": self.principal,
                                 "connected_at": b.started, "connection_state": "connected"}]}
        if method == "client.key":
            key = p["key"]
            if key.get("action") != "release":
                self.shell.write(key.get("text") or encode_key(key["key"], key.get("mods") or "", self.shell.frame))
            return {"handled": False}
        if method == "data.connect":
            if not self.attached:
                raise Refused("conflict", "attach to the session first", 409)
            return self.ticket()
        if method == "block.method":
            return self.terminal(p["method"].removeprefix(TERMINAL + "."), p.get("args") or {})
        if method.startswith(TERMINAL + "."):
            return self.terminal(method.removeprefix(TERMINAL + "."), p.get("args") or {})
        raise Refused("not_supported", f"ShellGuard's Rex bridge has no {method}")

    def ticket(self):
        raw = secrets.token_bytes(16)
        with self.shell.lock:
            self.bridge.tickets[raw] = time.monotonic() + 60
        return {"ticket": base64.urlsafe_b64encode(raw).decode().rstrip("="), "expires_in_ms": 60000}

    def resolve(self, query, kinds, scope):
        b = self.bridge
        matches = lambda kind, label, q: q in ("", label, b.ids[kind]) or (len(q) >= 4 and b.ids[kind].endswith(q))
        if not matches("session", b.label, scope.get("session", "")):
            return {"query": query, "status": "not_found"}
        for kind in kinds:
            if kind == "session" and matches(kind, b.label, query):
                return {"query": query, "status": "resolved", "target": {"kind": kind, **b.session()}}
            if kind == "window" and (query == "1" or matches(kind, b.label, query)):
                return {"query": query, "status": "resolved", "target": {
                    "kind": kind, "session_id": b.ids["session"], "window_id": b.ids["window"], "label": b.label}}
            if kind == "block" and matches(kind, "shell", query):
                return {"query": query, "status": "resolved", "target": {
                    "kind": kind, **{f"{k}_id": v for k, v in b.ids.items()}, "label": "shell", "where": "window 1"}}
        return {"query": query, "status": "not_found"}

    def terminal(self, name, args):
        shell = self.shell
        if name == "write":
            shell.write(args["data"])
            return {}
        if name == "input":
            out = ""
            for part in args["parts"]:
                if part.get("text") is not None:
                    out += part["text"]
                elif part.get("paste") is not None:
                    text = "".join(c if c in "\t\n\r" or not unicodedata.category(c) == "Cc" else " " for c in part["paste"])
                    bracketed = shell.frame.endswith(b"\x1b[?2004h")
                    out += f"\x1b[200~{text}\x1b[201~" if bracketed else text.replace("\r\n", "\r").replace("\n", "\r")
                elif part.get("key") is not None:
                    *mods, key = part["key"].split("+")
                    out += encode_key(key, "+".join(mods), shell.frame)
                else:
                    raise Refused("bad_request", "unknown input part")
            return {"bytes_written": shell.write(out)}
        if name == "resize":
            shell.resize(args["columns"], args["rows"])
            return {}
        if name == "size":
            return {"columns": shell.size[0], "rows": shell.size[1], "cell_width_px": 0, "cell_height_px": 0,
                    "owner": None, "desired": []}
        if name == "title":
            return {"title": shell.name}
        if name == "modes":
            frame = shell.frame
            return {"screen": "primary", "modes": [
                {"name": "cursor_keys", "number": 1, "set": b"\x1b[?1h" in frame[-20:]},
                {"name": "bracketed_paste", "number": 2004, "set": frame.endswith(b"\x1b[?2004h")}]}
        if name == "format":
            kind = args.get("format", "text")
            if kind not in ("text", "vt"):
                raise Refused("not_supported", f"this prototype has no {kind} format")
            with shell.lock:
                frame, size = shell.frame, shell.size
                history = [] if args.get("area") else [shell.rows.get(i, "") for i in range(shell.first, shell.end)]
            text = frame.decode() if kind == "vt" else "\n".join([*history, screen(frame, *size)])
            return {"content": text, "total": len(text.encode()), "eof": True}
        raise Refused("not_supported", f"ShellGuard's Rex bridge has no terminal method {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--listen", required=True, metavar="PATH", help="Unix socket for Rex clients, in a 0700 directory")
    parser.add_argument("--name", required=True, help="ShellGuard shell name, also the Rex session label")
    parser.add_argument("--resume", action="store_true", help="resume the detached shell NAME instead of starting it")
    parser.add_argument("--scrollback-lines", type=int, default=1000, metavar="N",
                        help="history to show, up to what sgd --scrollback-lines keeps (default %(default)s)")
    parser.add_argument("host", help="ShellGuard destination, [user@]host")
    parser.add_argument("sg", nargs=argparse.REMAINDER, help="-- followed by the sg command and its options")
    args = parser.parse_args()
    sg = [a for i, a in enumerate(args.sg) if i or a != "--"] or ["sg"]
    path = os.path.abspath(args.listen)
    parent = os.stat(os.path.dirname(path))
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        sys.exit("rex-bridge: the socket directory must be yours alone (0700)")
    os.umask(0o177)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(path)
    try:
        shell = Shell(sg, args.name, args.host, args.resume, args.scrollback_lines)
        shell.started.wait(30)
        if not shell.up:
            sys.exit("rex-bridge: no shell")
        listener.listen(64)
        bridge = Bridge(shell, args.name, path)
        log(f"serving {args.name} on unix://{path}")
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        while True:
            sock, _ = listener.accept()
            uid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
            if uid != os.getuid():
                sock.close()
                continue
            threading.Thread(target=bridge.handle, args=(sock,), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        os.unlink(path)
        if "shell" in locals():
            shell.stop()


if __name__ == "__main__":
    main()

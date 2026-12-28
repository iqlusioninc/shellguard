"""Exercise the bridge as a Rex app would, and check the result in real Rex."""
import base64, json, os, re, select, signal, socket, statistics, struct, subprocess, sys, threading, time

path, rex_path, bridge, sg, REX = sys.argv[1:6]
APC = re.compile(rb"\x1b_rex1;(\d+);(.*?)\x1b\\", re.S)


class WS:
    def __init__(self, url, proto):
        self.k = socket.socket(socket.AF_UNIX); self.k.settimeout(10); self.k.connect(path); self.buf = b""
        self.k.sendall(f"GET {url} HTTP/1.1\r\nHost: rex\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {proto}\r\n\r\n".encode())
        while b"\r\n\r\n" not in self.buf: self.more()
        head, self.buf = self.buf.split(b"\r\n\r\n", 1); assert b" 101 " in head, head
        self.lock = threading.Lock()
    def more(self):
        d = self.k.recv(1 << 18)
        if not d: raise EOFError
        self.buf += d
    def take(self, n):
        while len(self.buf) < n: self.more()
        r, self.buf = self.buf[:n], self.buf[n:]; return r
    def send(self, data, op=1):
        m = os.urandom(4); n = len(data)
        h = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n))
        with self.lock: self.k.sendall(h + m + bytes(b ^ m[i & 3] for i, b in enumerate(data)))
    def recv(self):
        a, b = self.take(2); n = b & 127
        if n == 126: n = struct.unpack(">H", self.take(2))[0]
        elif n == 127: n = struct.unpack(">Q", self.take(8))[0]
        d = self.take(n)
        if a & 15 == 8: raise EOFError(d)
        return d


class App:
    def __init__(self):
        self.ws = WS("/api/control", "rex.control.v1"); self.n = 0
        self.ws.send(json.dumps({"type": "hello", "api_revision": 64, "client": {"kind": "app", "name": "test", "version": "0"}}).encode())
        assert json.loads(self.ws.recv())["type"] == "welcome"
        boot = self.call("session.bootstrap", {"event_scope": "session"})["selected_session"]["view"]
        self.at = {"session_id": boot["session_id"], "block_id": boot["windows"][0]["focused_block_id"]}
    def call(self, method, payload):
        self.n += 1; self.ws.send(json.dumps({"type": "request", "id": str(self.n), "method": method, "payload": payload}).encode())
        while True:
            m = json.loads(self.ws.recv())
            if m["type"] == "response": break
        if "error" in m: raise RuntimeError(m["error"]["message"])
        return m["payload"]
    def term(self, name, **args): return self.call(f"com.superlogical.terminal.{name}", {**self.at, "args": args})


class Term:
    def __init__(self, app):
        self.data = b""; self.cv = threading.Condition()
        t = app.call("data.connect", {**app.at, "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"})["ticket"]
        self.ticket = b"\x01" + base64.urlsafe_b64decode(t + "=="); self.open(self.ticket)
    def open(self, hello):
        self.ws = WS("/api/data", "rex.data.terminal.v1"); self.ws.send(hello, 2); w = self.ws.recv()
        if w[0] != 0x81: raise OSError(f"rejected {w.hex()}")
        assert len(w) == 32; self.token = w[1:17]; self.nonce = struct.unpack("<Q", w[24:])[0]; self.ws.k.settimeout(None)
        self.th = threading.Thread(target=self.pump, args=(self.ws,), daemon=True); self.th.start()
    def pump(self, ws):
        try:
            while True:
                d = ws.recv()
                with self.cv: self.data += d; self.cv.notify_all()
        except (OSError, EOFError): pass
    def drop(self): self.ws.k.shutdown(socket.SHUT_RDWR); self.th.join(5)
    def resume(self): self.open(b"\x02" + self.token + struct.pack("<Q", len(self.data)))
    def until(self, what, start=0, limit=15):
        end = time.time() + limit
        with self.cv:
            while what not in self.data[start:]:
                if not self.cv.wait(max(0, end - time.time())) and time.time() > end: raise TimeoutError(f"{what!r} not seen in {self.data[start:][-300:]!r}")


def check(name, f):
    try: r = f(); print("PASS", name + (f": {r}" if r else ""), flush=True)
    except Exception as x: print("FAIL", name, type(x).__name__, x, flush=True)


a = App(); t = Term(a); submit = lambda s: a.term("input", parts=[{"text": s}, {"key": "enter"}])

def first():
    t.until(b"\x1b[?2004"); assert t.data.startswith(b"GHOSTSNP")
    i = t.data.index(b"\x1b_rex1"); m = APC.match(t.data[i:]); assert int(m[1]) == t.nonce
    assert json.loads(m[2])["cols"] == 80
check("stream starts with a snapshot, a size and the screen", first)

def resize():
    n = len(t.data); a.term("resize", columns=100, rows=30); submit("clear; stty size"); t.until(b"30 100", n)
    m = APC.search(t.data[n:]); assert json.loads(m[2])["cols"] == 100
    a.term("resize", columns=400, rows=300); time.sleep(.3); s = a.term("size"); assert (s["columns"], s["rows"]) == (200, 80)
    a.term("resize", columns=90, rows=25); time.sleep(.3)
check("resize reaches the program, and an oversized one is capped", resize)

def typing():
    submit("clear; stty -echo -icanon; cat"); time.sleep(.5); out = []
    for i in range(100):
        n = len(t.data); c = f"<{i}>"; b = time.perf_counter(); a.term("write", data=c); t.until(c.encode()[-2:], n, 5); out.append((time.perf_counter() - b) * 1000); time.sleep(.01)
    return f"median {statistics.median(out):.1f} ms, p95 {sorted(out)[94]:.1f} ms, worst {max(out):.1f} ms"
check("typing delay", typing)
a.term("write", data="\x03"); time.sleep(.3); submit("stty sane; clear"); time.sleep(.4)

def rendered(stream, cols, rows):
    """Replay the stream's terminal bytes in a real Rex terminal and read its text."""
    body = APC.sub(b"", stream[stream.index(b"\x1b_rex1"):]); f = os.path.abspath("replay.bin"); open(f, "wb").write(body)
    run = lambda *x: subprocess.run([REX, "-S", f"unix://{rex_path}", *x], capture_output=True, text=True, timeout=20)
    label = f"replay{time.time_ns()}"; r = run("new", label, "--", "/bin/sh", "-c", f"stty -echo -onlcr; sleep 1; cat {f}; sleep 30"); assert r.returncode == 0, r.stderr
    v = json.loads(run("api", "call", "-s", label, "session.view").stdout); sid = v["session_id"]; bid = v["windows"][0]["focused_block_id"]
    x = run("api", "call", "-s", label, "com.superlogical.terminal.resize", json.dumps({"session_id": sid, "block_id": bid, "args": {"columns": cols, "rows": rows}})); assert x.returncode == 0, x.stderr
    time.sleep(2); return run("capture", "-s", label).stdout

def same():
    submit(r"""printf '\303\251t\303\251 \346\274\242\345\255\227 \033[1;31mred\033[0m\n'; seq 1 9 | tr '\n' ' '; printf '\n%s\n' "$(seq -s, 1 60)" """); time.sleep(.6)
    mine = a.term("format", format="text")["content"].rstrip(); real = rendered(t.data, 90, 25).rstrip()
    norm = lambda s: [l.rstrip() for l in s.splitlines()]
    assert "été 漢字 red" in mine, mine
    assert norm(mine)[-6:] == norm(real)[-6:], (mine[-400:], real[-400:])
check("real Rex draws the same screen from our stream (wide text, color, wrap)", same)

def history():
    n = len(t.data); submit("clear; seq -f 'line %g' 1 200"); t.until(b"line 200", n); time.sleep(1.2)
    want = [f"line {i}" for i in range(1, 201)]; pick = lambda s: [l.rstrip() for l in s.splitlines() if re.fullmatch(r"line \d+ *", l)]
    mine = pick(a.term("format")["content"]); assert mine == want, (len(mine), mine[:3], mine[-3:])
    real = pick(rendered(t.data, 90, 25)); assert real == want, (len(real), real[:3], real[-3:])
    late = Term(App()); late.until(b"line 200"); time.sleep(.3); real = pick(rendered(late.data, 90, 25)); late.drop(); assert real == want, ("late", len(real))
    n = len(t.data); submit("echo more-$((1+1))"); t.until(b"more-2", n); time.sleep(.5)
    real = pick(rendered(t.data, 90, 25)); assert real == want, ("again", len(real))
check("real Rex shows 200 lines of scrollback once each, also for a late client", history)

def ctrl():
    n = len(t.data); submit("clear; stty -icanon -echo; dd bs=1 count=1 2>/dev/null | od -An -tx1; stty sane"); time.sleep(.5); a.term("input", parts=[{"key": "ctrl+]"}]); t.until(b" 1d", n)
check("Ctrl-] reaches the program", ctrl)

def full():
    n = len(t.data); submit("clear; TERM=xterm less -N /etc/services"); time.sleep(1); 
    s = a.term("format")["content"]; assert "1 " in s.splitlines()[0], s[:200]
    a.term("write", data=" "); time.sleep(.5); s2 = a.term("format")["content"]; assert s != s2
    real = rendered(t.data, 90, 25); assert [l.rstrip() for l in real.splitlines()][:20] == [l.rstrip() for l in s2.splitlines()][:20], (real[:500], s2[:500])
    a.term("write", data="q"); time.sleep(.3)
check("a full-screen program (less) pages and redraws", full)

def output():
    n = len(t.data); b = time.time(); submit("clear; seq 1 300000; echo end-$((1+1))"); t.until(b"end-2", n, 60); took = time.time() - b
    s = a.term("format")["content"].splitlines(); i = s.index("end-2"); assert s[i-3:i] == ["299998", "299999", "300000"]
    return f"2 MB of output in {took:.1f} s, {(len(t.data)-n)/1e3:.0f} kB of redraws sent"
check("heavy output ends on the right screen", output)

def dropped():
    submit("clear"); time.sleep(.3); t.drop(); submit("echo while-$((2+3))-away"); time.sleep(.5); n = len(t.data); t.resume(); t.until(b"while-5-away", n)
    n = len(t.data); submit("echo back-$((2+3))"); t.until(b"back-5", n)
check("a dropped Rex stream resumes with the missed screen", dropped)

def bad():
    for hello in (t.ticket, b"\x01" + bytes(16), b"\x02" + bytes(24)):
        w = WS("/api/data", "rex.data.terminal.v1"); w.send(hello, 2); assert w.recv() == b"\x82\x01"
check("used, unknown and forged tickets are refused", bad)

def two():
    a2 = App(); t2 = Term(a2); n, n2 = len(t.data), len(t2.data); submit("clear; echo both-$((3+3))"); t.until(b"both-6", n); t2.until(b"both-6", n2)
    n = len(t.data); a2.term("write", data="echo second-$((3+4))\r"); t.until(b"second-7", n)
    t2.drop()
check("two Rex clients share the shell, both can type", two)

def lost():
    n = len(t.data); submit("v=alive-$$; clear; echo $v"); t.until(b"alive-", n); time.sleep(.3); v = re.search(r"alive-\d+", a.term("format")["content"])[0]
    pid = subprocess.run(["pgrep", "-P", bridge, "-f", sg], capture_output=True, text=True).stdout.split()[0]; os.kill(int(pid), signal.SIGKILL); time.sleep(.6)
    try: a.term("write", data="x"); raise AssertionError("input was accepted while disconnected")
    except RuntimeError as x: assert "input was not sent" in str(x)
    b = time.time(); n = len(t.data)
    while time.time() - b < 45:
        try: submit("clear; echo now-$v"); break
        except RuntimeError: time.sleep(.3)
    t.until(b"now-" + v.encode(), n); return f"same shell after {time.time()-b:.0f} s, input refused meanwhile"
check("sg is killed: the bridge resumes the same shell on the same Rex stream", lost)

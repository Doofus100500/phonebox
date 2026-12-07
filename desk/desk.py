"""Standalone PhoneBox Desk monitor. No imports from the full agent."""

import argparse
import datetime as dt
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


@contextmanager
def wall_deadline(sock, seconds):
    # Hold a distinct descriptor throughout cancellation; fd reuse cannot target a later client.
    with socket.socket(fileno=os.dup(sock.fileno())) as guard:

        def interrupt():
            with suppress(OSError):
                guard.shutdown(socket.SHUT_RDWR)

        timer = threading.Timer(seconds, interrupt)
        timer.daemon = True
        timer.start()
        try:
            yield
        finally:
            timer.cancel()
            timer.join()


def init(state):
    state.mkdir(mode=0o700, parents=True, exist_ok=False)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-days",
            "365",
            "-subj",
            "/CN=PhoneBox Desk",
            "-keyout",
            str(state / "key.pem"),
            "-out",
            str(state / "cert.pem"),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    (state / "token").write_text(secrets.token_urlsafe(32))


def server(state, host, port, snapshot):
    ip = ipaddress.IPv4Address(host)
    if not any(
        ip in ipaddress.ip_network(n)
        for n in ("127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12")
    ):
        raise ValueError("Choose a specific private LAN IPv4 address")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(state / "cert.pem", state / "key.pem")
    token = (state / "token").read_text()
    if len(token) < 40 or not token.isascii():
        raise ValueError("Invalid enrollment state")

    class Listener(HTTPServer):
        def get_request(self):
            sock, addr = super().get_request()
            sock.settimeout(3)
            try:
                with wall_deadline(sock, 3):
                    return ctx.wrap_socket(sock, server_side=True), addr
            except OSError:
                sock.close()
                raise

    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            try:
                with wall_deadline(self.connection, 4):
                    super().handle()
            except (ConnectionError, ssl.SSLError, TimeoutError):
                pass

        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if not hmac.compare_digest(
                self.headers.get("Authorization", "").encode("latin1"),
                ("Bearer " + token).encode(),
            ):
                self.send_error(403)
                return
            if self.path != "/v1/status":
                self.send_error(404)
                return
            data = json.dumps(snapshot(), allow_nan=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    listener = Listener((host, port), Handler)
    der = ssl.PEM_cert_to_DER_cert((state / "cert.pem").read_text())
    return listener, {
        "host": host,
        "port": listener.server_port,
        "pin": hashlib.sha256(der).hexdigest(),
        "key": token,
    }


def fetch(ticket, method="GET", path="/v1/status"):
    # The out-of-band DER fingerprint is our trust anchor. Check before sending credentials.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with (
        socket.create_connection(
            (str(ipaddress.IPv4Address(ticket["host"])), ticket["port"]), timeout=4
        ) as raw,
        ctx.wrap_socket(raw) as sock,
    ):
        cert = sock.getpeercert(binary_form=True)
        if not cert or not hmac.compare_digest(
            hashlib.sha256(cert).hexdigest(), ticket["pin"]
        ):
            raise ValueError("Certificate changed; pair again locally")
        sock.sendall(
            f"{method} {path} HTTP/1.0\r\nAuthorization: Bearer {ticket['key']}\r\n\r\n".encode(
                "ascii"
            )
        )
        r = http.client.HTTPResponse(sock)
        r.begin()
        if r.status != 200:
            raise PermissionError(r.status)
        body = r.read(16385)
        if len(body) > 16384:
            raise ValueError("Oversize snapshot")
        return json.loads(body)


def attention(path, now):
    if path is None:
        return None
    try:
        with path.open("rb") as f:
            data = json.loads(f.read(2049))
        if (
            isinstance(data, dict)
            and type(data.get("at")) is int
            and 0 <= now - data["at"] <= 120
            and data.get("state") in ("running", "waiting", "done")
        ):
            return data["state"]
    except (OSError, ValueError):
        pass
    return None


def windows(result):
    rate = (
        (result.get("rateLimitsByLimitId") or {}).get("codex")
        or result.get("rateLimits")
        or {}
    )
    out = []
    for key in ("primary", "secondary"):
        w = rate.get(key) or {}
        u = w.get("usedPercent")
        m = w.get("windowDurationMins")
        t = w.get("resetsAt")
        if (
            isinstance(u, (int, float))
            and not isinstance(u, bool)
            and 0 <= u <= 100
            and type(m) is int
            and m > 0
        ):
            out.append(
                {
                    "minutes": m,
                    "remaining": round(100 - u, 1),
                    "reset": t if type(t) is int and 0 < t < 253402300800 else None,
                }
            )
    return out


def quota():
    # Called only by the collector subprocess; parent enforces total process-group timeout.
    p = subprocess.Popen(
        ["codex", "app-server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    assert p.stdin is not None and p.stdout is not None
    stdin, stdout = p.stdin, p.stdout

    def send(**m):
        stdin.write(json.dumps(m) + "\n")
        stdin.flush()

    def response(i):
        for line in stdout:
            m = json.loads(line)
            if "method" not in m and m.get("id") == i:
                return m["result"]
        raise ValueError("No quota response")

    try:
        send(
            id=1,
            method="initialize",
            params={"clientInfo": {"name": "phonebox_desk", "version": "1"}},
        )
        response(1)
        send(method="initialized")
        send(id=2, method="account/rateLimits/read")
        return windows(response(2))
    finally:
        p.kill()
        p.wait()


def read_quota():
    p = subprocess.Popen(
        [sys.executable, __file__, "_quota"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        out, _ = p.communicate(timeout=18)
        return json.loads(out) if p.returncode == 0 else []
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return []


class Metrics:
    def __init__(self, source=None):
        self.source = source
        import psutil

        self.ps = psutil
        self.q = ([], None)
        self.net = None
        threading.Thread(target=self.refresh, daemon=True).start()

    def refresh(self):
        while True:
            q = read_quota()
            if q:
                self.q = (q, int(time.time()))
            time.sleep(120)

    def __call__(self):
        p = self.ps
        n = p.net_io_counters()
        now = time.monotonic()
        speed = None
        if self.net:
            last, rx, tx = self.net
            elapsed = now - last
            if elapsed > 0:
                speed = [
                    max(0, round((x - y) / elapsed))
                    for x, y in ((n.bytes_recv, rx), (n.bytes_sent, tx))
                ]
        self.net = (now, n.bytes_recv, n.bytes_sent)
        q, when = self.q
        return {
            "attention": attention(self.source, int(time.time())),
            "at": int(time.time()),
            "cpu": p.cpu_percent(interval=0.1),
            "ram": p.virtual_memory().percent,
            "free": p.disk_usage("/").free,
            "network": speed,
            "quota": q,
            "quotaAt": when,
        }


def render(s):
    stamp = lambda t: dt.datetime.fromtimestamp(
        t, dt.timezone(dt.timedelta(hours=3))
    ).strftime("%d.%m %H:%M МСК")
    lines = [
        "ЛУМИ  /  РАБОЧЕЕ МЕСТО",
        "Mac · " + stamp(s["at"]),
        f"CPU {s['cpu']}%   RAM {s['ram']}%   Свободно {s['free'] / 2**30:.1f} ГиБ",
    ]
    lines.insert(
        1,
        {
            "waiting": "Нужен Андрей",
            "running": "Агент работает",
            "done": "Задача завершена",
        }.get(s.get("attention"), "Луми · нет свежего статуса"),
    )
    if s["network"]:
        lines.append(
            "Сеть  ↓ {:.0f}   ↑ {:.0f} КиБ/с".format(
                *tuple(v / 1024 for v in s["network"])
            )
        )
    lines += ["", "CODEX · ОСТАТОК"]
    if not s["quota"]:
        lines.append("Нет данных")
    else:
        lines.append(
            ("Устарело · " if time.time() - s["quotaAt"] > 180 else "Обновлено · ")
            + stamp(s["quotaAt"])
        )
        for w in s["quota"]:
            label = {300: "5 часов", 10080: "Неделя"}.get(
                w["minutes"], f"{w['minutes']} мин"
            )
            lines.append(
                f"{label}: {w['remaining']}% · сброс {stamp(w['reset']) if w['reset'] else 'неизвестен'}"
            )
    return "\n".join(lines)


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["_quota"]:
        print(json.dumps(quota()))
        return
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="cmd", required=True)
    for name in ("init", "serve"):
        sub = subs.add_parser(name)
        sub.add_argument("--state", type=Path, default=Path.home() / ".phonebox-desk")
        if name == "serve":
            sub.add_argument("--host", required=True)
            sub.add_argument("--port", type=int, default=8766)
    sub = subs.add_parser("screen")
    sub.add_argument("ticket", type=Path)
    sub.add_argument("--once", action="store_true")
    a = parser.parse_args()
    if a.cmd == "init":
        init(a.state)
        return
    if a.cmd == "serve":
        listener, t = server(a.state, a.host, a.port, Metrics(a.state / "lumi.json"))
        ticket = a.state / "phone.json"
        ticket.write_text(json.dumps(t))
        print("Билет сопряжения:", ticket, flush=True)
        try:
            listener.serve_forever()
        finally:
            listener.server_close()
    else:
        t = json.loads(a.ticket.read_text())
        last = None
        while True:
            try:
                s = fetch(t)
                text = render(s)
                last = s["at"]
            except (OSError, ValueError, KeyError, http.client.HTTPException) as e:
                if a.once:
                    raise SystemExit("Нет подтверждённого соединения") from e
                text = "Mac не на связи / сопряжение не подтверждено" + (
                    f" · {int(time.time() - last)} с назад" if last else ""
                )
            print(("" if a.once else "\033[2J\033[H") + text, flush=True)
            if a.once:
                return
            time.sleep(5)


if __name__ == "__main__":
    main()

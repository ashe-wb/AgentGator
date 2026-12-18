"""Milestone 2 tests: live EgressProxy over loopback (origin + CONNECT echo servers)."""
import http.client
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

from agentgator.policy import Policy
from agentgator.proxy import EgressProxy


class _OriginHandler(http.server.BaseHTTPRequestHandler):
    def _respond(self, body: bytes):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._respond(json.dumps({"method": "GET", "path": self.path}).encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self._respond(json.dumps({"method": "POST", "echo": body.decode("utf-8", "replace")}).encode())

    def log_message(self, fmt, *args):
        pass


class _EchoServer:
    """Raw TCP echo server for CONNECT tunnel tests."""

    def __init__(self, host: str = "127.0.0.1"):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._srv = socket.socket(family, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((host, 0))
        self._srv.listen(16)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn: socket.socket):
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                conn.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


def _proxy_get(proxy_port: int, url: str, method: str = "GET", body: bytes | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
    try:
        conn.request(method, url, body=body)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data
    finally:
        conn.close()


class ProxyTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
        cls.origin.daemon_threads = True
        cls.origin.port = cls.origin.server_address[1]
        cls.origin_thread = threading.Thread(target=cls.origin.serve_forever, daemon=True)
        cls.origin_thread.start()
        cls.echo = _EchoServer()
        try:
            cls.echo6 = _EchoServer("::1")
        except OSError:
            cls.echo6 = None  # no IPv6 loopback on this host

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()
        cls.origin.server_close()
        cls.echo.stop()
        if cls.echo6 is not None:
            cls.echo6.stop()

    def setUp(self):
        self.logfile = tempfile.NamedTemporaryFile("r", suffix=".jsonl", delete=False)
        self.logfile.close()
        self.proxies: list[EgressProxy] = []

    def tearDown(self):
        for p in self.proxies:
            p.stop()
        os.unlink(self.logfile.name)

    def make_proxy(self, policy: Policy, **kw) -> EgressProxy:
        proxy = EgressProxy(policy, log_path=self.logfile.name, **kw)
        proxy.start()
        self.proxies.append(proxy)
        return proxy

    def read_log(self) -> list[dict]:
        with open(self.logfile.name, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def wait_for_log(self, n: int = 1, timeout: float = 5.0) -> list[dict]:
        """Poll the audit log; the handler records after flushing the response."""
        deadline = time.time() + timeout
        entries: list[dict] = []
        while time.time() < deadline:
            entries = self.read_log()
            if len(entries) >= n:
                return entries
            time.sleep(0.05)
        return entries

    def _raw_post_chunked(self, proxy_port: int, url: str, chunks: list[bytes],
                          terminator: bool = True):
        """Send a raw HTTP/1.1 POST with Transfer-Encoding: chunked.

        Returns (status, body). `terminator=False` leaves the body
        unterminated, for tests where the proxy must cut the connection
        before reading the terminator (an unread body would make the kernel
        send RST, which can eat the response).
        """
        sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
        try:
            sock.sendall(f"POST {url} HTTP/1.1\r\n"
                         f"Host: 127.0.0.1\r\n"
                         f"Transfer-Encoding: chunked\r\n\r\n".encode())
            for c in chunks:
                sock.sendall(f"{len(c):x}\r\n".encode() + c + b"\r\n")
            if terminator:
                sock.sendall(b"0\r\n\r\n")
            sock.settimeout(10)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head_blob, _, rest = buf.partition(b"\r\n\r\n")
            status = int(head_blob.split(b" ")[1])
            length = 0
            for line in head_blob.split(b"\r\n")[1:]:
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"content-length":
                    length = int(v.strip())
            while len(rest) < length:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                rest += chunk
            return status, rest[:length]
        finally:
            sock.close()


class TestPlainHTTP(ProxyTestCase):
    def test_get_allowed_localhost(self):
        policy = Policy(mode="allowlist", allow_domains=[])  # localhost always allowed
        proxy = self.make_proxy(policy)
        status, body = _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/hello")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["path"], "/hello")

    def test_post_body_forwarded(self):
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        status, body = _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/up",
                                  method="POST", body=b"payload-123")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["echo"], "payload-123")

    def test_deny_not_in_allowlist(self):
        policy = Policy(mode="allowlist", allow_domains=["pypi.org"])
        proxy = self.make_proxy(policy)
        status, body = _proxy_get(proxy.port, "http://blocked-test.invalid/x")
        self.assertEqual(status, 403)
        payload = json.loads(body)
        self.assertEqual(payload["error"], "policy_denied")
        self.assertEqual(payload["reason"], "not_in_allowlist")

    def test_deny_domain_overrides_allow(self):
        policy = Policy(mode="allowlist", allow_domains=[".invalid"],
                        deny_domains=["secret.invalid"])
        proxy = self.make_proxy(policy)
        status, body = _proxy_get(proxy.port, "http://secret.invalid/")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["reason"], "denied_domain")
        status2, _ = _proxy_get(proxy.port, "http://open.invalid/")
        # allowed by policy -> dials a reserved-TLD host that cannot resolve -> 502, NOT 403
        self.assertEqual(status2, 502)

    def test_mode_off_allows_localhost_only(self):
        policy = Policy(mode="off")
        proxy = self.make_proxy(policy)
        status, _ = _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/")
        self.assertEqual(status, 200)

    def test_mode_off_denies_external(self):
        # P0-2: mode "off" = strict offline — zero external egress.
        policy = Policy(mode="off")
        proxy = self.make_proxy(policy)
        for url in ("http://pypi.org/", "http://example.com/"):
            status, body = _proxy_get(proxy.port, url)
            self.assertEqual(status, 403, url)
            payload = json.loads(body)
            self.assertEqual(payload["error"], "policy_denied")
            self.assertEqual(payload["reason"], "offline_mode")

    def test_audit_mode_allows_and_logs(self):
        policy = Policy(mode="audit", allow_domains=[])
        proxy = self.make_proxy(policy)
        status, _ = _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/")
        self.assertEqual(status, 200)
        entries = self.wait_for_log(1)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["action"], "ALLOW")

    def test_upload_cap_413(self):
        policy = Policy(mode="allowlist", allow_domains=[], max_upload_bytes=1000)
        proxy = self.make_proxy(policy)
        status, body = _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/big",
                                  method="POST", body=b"x" * 5000)
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(body)["error"], "upload_cap_exceeded")

    def test_query_string_preserved(self):
        # P1-4: the origin-form target forwarded upstream must keep the query.
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        status, body = _proxy_get(proxy.port,
                                  f"http://127.0.0.1:{self.origin.port}/hello?a=1&b=2")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["path"], "/hello?a=1&b=2")

    def test_request_headers_scored_not_persisted(self):
        # P1-4: request headers feed risk scoring but never hit the audit log.
        jwt = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dGhpc0lzQVNpZ25hdHVyZQ")
        policy = Policy(mode="off")
        proxy = self.make_proxy(policy)
        _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/warmup")
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
        try:
            conn.request("GET", f"http://127.0.0.1:{self.origin.port}/",
                         headers={"Authorization": f"Bearer {jwt}"})
            conn.getresponse().read()
        finally:
            conn.close()
        entries = self.wait_for_log(2)
        self.assertEqual(len(entries), 2)
        self.assertTrue(any(r.startswith("secret_leak:") for r in entries[-1]["risk_reasons"]))
        raw = open(self.logfile.name, encoding="utf-8").read()
        self.assertNotIn("Authorization", raw)
        self.assertNotIn(jwt, raw)

    def test_chunked_upload_forwarded(self):
        # P1-4: chunked bodies are read and forwarded intact.
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        status, body = self._raw_post_chunked(
            proxy.port, f"http://127.0.0.1:{self.origin.port}/up",
            [b"chunk-1-", b"chunk-2"])
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["echo"], "chunk-1-chunk-2")

    def test_chunked_upload_cap_413(self):
        # P1-4: the upload cap is enforced on chunked bodies too.
        policy = Policy(mode="allowlist", allow_domains=[], max_upload_bytes=1000)
        proxy = self.make_proxy(policy)
        status, body = self._raw_post_chunked(
            proxy.port, f"http://127.0.0.1:{self.origin.port}/up",
            [b"x" * 600, b"y" * 600], terminator=False)
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(body)["error"], "upload_cap_exceeded")

    def test_chunked_malformed_400(self):
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        try:
            sock.sendall(f"POST http://127.0.0.1:{self.origin.port}/up HTTP/1.1\r\n"
                         f"Host: 127.0.0.1\r\n"
                         f"Transfer-Encoding: chunked\r\n\r\nZZ\r\n".encode())
            sock.settimeout(10)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            self.assertIn(b"400", buf.split(b"\r\n", 1)[0])
        finally:
            sock.close()

    def test_chunked_denied_closes_cleanly(self):
        # P1-4: a denied chunked request is never parsed; the connection closes.
        policy = Policy(mode="allowlist", allow_domains=["pypi.org"])
        proxy = self.make_proxy(policy)
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        try:
            sock.sendall(b"POST http://blocked-test.invalid/x HTTP/1.1\r\n"
                         b"Host: blocked-test.invalid\r\n"
                         b"Transfer-Encoding: chunked\r\n\r\n")
            sock.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            self.assertIn(b"403", buf.split(b"\r\n", 1)[0])
            head_blob, _, rest = buf.partition(b"\r\n\r\n")
            length = 0
            for line in head_blob.split(b"\r\n")[1:]:
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"content-length":
                    length = int(v.strip())
            while len(rest) < length:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                rest += chunk
            # close_connection must be set: a clean FIN follows the response.
            self.assertEqual(sock.recv(4096), b"")
        finally:
            sock.close()

    def test_secret_in_url_scored_high(self):
        policy = Policy(mode="off")
        proxy = self.make_proxy(policy)
        # warm-up request so the scored one is not "first seen" (first_seen would add +10)
        _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/warmup")
        _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/?k=AKIAABCDEFGHIJKLMNOP")
        entries = self.wait_for_log(2)
        self.assertIn(entries[-1]["risk_level"], ("HIGH", "CRITICAL"))
        self.assertIn("secret_leak:aws_access_key", entries[-1]["risk_reasons"])

    def test_concurrency(self):
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        results: list[int] = []
        lock = threading.Lock()

        def worker(i: int):
            try:
                status, _ = _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/{i}")
            except OSError:
                status = 0
            with lock:
                results.append(status)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
        self.assertEqual(results, [200] * 8)


class TestConnectTunnel(ProxyTestCase):
    def _raw_connect(self, proxy_port: int, target: str) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
        sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode()
        if not status_line.startswith("HTTP/1.1 200"):
            sock.close()
            raise AssertionError(f"CONNECT failed: {status_line} {buf!r}")
        return sock

    def test_connect_tunnel_to_local_echo(self):
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        sock = self._raw_connect(proxy.port, f"127.0.0.1:{self.echo.port}")
        try:
            sock.sendall(b"ping-through-tunnel")
            sock.settimeout(5)
            data = b""
            while not data.endswith(b"tunnel"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            self.assertEqual(data, b"ping-through-tunnel")
        finally:
            sock.close()

    def test_connect_denied_before_dial(self):
        policy = Policy(mode="allowlist", allow_domains=["pypi.org"])
        proxy = self.make_proxy(policy)
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(b"CONNECT blocked-test.invalid:443 HTTP/1.1\r\nHost: blocked-test.invalid:443\r\n\r\n")
        sock.settimeout(5)
        resp = b""
        while b"policy_denied" not in resp:
            chunk = sock.recv(65536)
            if not chunk:
                break
            resp += chunk
        sock.close()
        self.assertIn(b"403", resp.split(b"\r\n", 1)[0])
        self.assertIn(b"policy_denied", resp)

    def test_connect_upload_cap_enforced(self):
        policy = Policy(mode="allowlist", allow_domains=[], max_upload_bytes=100)
        proxy = self.make_proxy(policy)
        sock = self._raw_connect(proxy.port, f"127.0.0.1:{self.echo.port}")
        sock.settimeout(5)
        sock.sendall(b"y" * 500)
        try:
            sock.recv(65536)  # may get nothing or EOF once the cap trips
        except OSError:
            pass
        sock.close()
        deadline = time.time() + 5
        entries = []
        while time.time() < deadline:
            entries = [e for e in self.read_log() if e.get("tunnel")]
            if entries:
                break
            time.sleep(0.1)
        self.assertTrue(entries)
        self.assertEqual(entries[-1]["reason"], "upload_cap_exceeded")
        self.assertEqual(entries[-1]["action"], "DENY")

    def test_connect_tunnel_ipv6_loopback(self):
        # P0-3: bracketed IPv6 CONNECT targets must be un-bracketed before dial.
        if self.echo6 is None:
            self.skipTest("no IPv6 loopback available")
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        sock = self._raw_connect(proxy.port, f"[::1]:{self.echo6.port}")
        try:
            sock.sendall(b"ping-v6")
            sock.settimeout(5)
            data = b""
            while not data.endswith(b"v6"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            self.assertEqual(data, b"ping-v6")
        finally:
            sock.close()

    def test_connect_ipv6_refused_dials_correctly(self):
        # A closed ::1 port must yield ConnectionRefusedError (brackets
        # stripped, real dial attempted) — not a gaierror from dialing
        # "[::1]" literally as a hostname.
        if self.echo6 is None:
            self.skipTest("no IPv6 loopback available")
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        port = s.getsockname()[1]
        s.close()
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        try:
            sock.sendall(f"CONNECT [::1]:{port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            sock.settimeout(10)
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
            head_blob, _, body = resp.partition(b"\r\n\r\n")
            self.assertIn(b"502", head_blob.split(b"\r\n", 1)[0])
            length = 0
            for line in head_blob.split(b"\r\n")[1:]:
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"content-length":
                    length = int(v.strip())
            while len(body) < length:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                body += chunk
            self.assertIn(b"upstream_connect_failed", body)
        finally:
            sock.close()
        entries = self.wait_for_log(1)
        self.assertIn("ConnectionRefusedError", entries[0]["reason"])

    def test_connect_tunnel_records_duration_and_counters(self):
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        sock = self._raw_connect(proxy.port, f"127.0.0.1:{self.echo.port}")
        sock.sendall(b"abc")
        sock.settimeout(5)
        sock.recv(4096)
        sock.close()
        deadline = time.time() + 5
        entry = None
        while time.time() < deadline:
            entry = next((e for e in self.read_log() if e.get("tunnel")), None)
            if entry:
                break
            time.sleep(0.05)
        self.assertIsNotNone(entry, "no tunnel log entry")
        self.assertIsInstance(entry["duration_ms"], int)
        self.assertGreaterEqual(entry["duration_ms"], 0)
        self.assertEqual(entry["bytes_up"], 3)
        self.assertEqual(entry["bytes_down"], 3)

    @unittest.skipUnless(sys.platform == "darwin", "uses /dev/fd")
    def test_connect_tunnels_do_not_leak_fds(self):
        # P1-5: every CONNECT tunnel must close both sockets; a leaked
        # upstream FD per tunnel would exhaust the wrapper's FD budget.
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)

        def fd_count() -> int:
            return len(os.listdir("/dev/fd"))

        warm = self._raw_connect(proxy.port, f"127.0.0.1:{self.echo.port}")
        warm.close()
        deadline = time.time() + 5
        while not [e for e in self.read_log() if e.get("tunnel")] and time.time() < deadline:
            time.sleep(0.05)
        before = fd_count()
        for _ in range(20):
            s = self._raw_connect(proxy.port, f"127.0.0.1:{self.echo.port}")
            s.close()
        deadline = time.time() + 10
        while time.time() < deadline:
            if len([e for e in self.read_log() if e.get("tunnel")]) >= 21:
                break
            time.sleep(0.1)
        time.sleep(0.3)  # let any transient FDs settle
        after = fd_count()
        self.assertLessEqual(after, before + 6)


class TestLifecycle(ProxyTestCase):
    def test_clean_shutdown_no_leaks(self):
        baseline = threading.active_count()
        policy = Policy(mode="off")
        proxy = EgressProxy(policy, log_path=self.logfile.name)
        port = proxy.start()
        self.proxies.append(proxy)
        _proxy_get(port, f"http://127.0.0.1:{self.origin.port}/")
        proxy.stop()
        self.proxies.remove(proxy)
        # listening port must be closed
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        # handler threads reaped (allow brief slack for daemon cleanup)
        deadline = time.time() + 5
        while threading.active_count() > baseline + 1 and time.time() < deadline:
            time.sleep(0.1)
        self.assertLessEqual(threading.active_count(), baseline + 1)

    def test_jsonl_log_format(self):
        policy = Policy(mode="allowlist", allow_domains=[])
        proxy = self.make_proxy(policy)
        _proxy_get(proxy.port, f"http://127.0.0.1:{self.origin.port}/logme")
        entries = self.wait_for_log(1)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        for key in ("ts", "agent", "mode", "action", "reason", "method", "host",
                    "port", "url", "bytes_up", "bytes_down", "risk_score",
                    "risk_level", "risk_reasons", "session_id"):
            self.assertIn(key, entry)
        self.assertEqual(entry["action"], "ALLOW")



class TestPolicyDecision(unittest.TestCase):
    """Unit tests for the policy decision matrix (no sockets involved)."""

    def test_off_mode_is_strict_offline(self):
        from agentgator.proxy import _policy_decision
        p = Policy(mode="off")
        for h in ("pypi.org", "example.com", "github.com", "8.8.8.8"):
            self.assertEqual(_policy_decision(p, h, True), (False, "offline_mode"), h)
        for h in ("localhost", "127.0.0.1", "::1"):
            self.assertEqual(_policy_decision(p, h, True), (True, "localhost"), h)
            self.assertEqual(_policy_decision(p, h, False), (False, "offline_mode"), h)

    def test_invalid_hostname(self):
        from agentgator.proxy import _policy_decision
        p = Policy(mode="allowlist", allow_domains=["pypi.org"])
        self.assertEqual(_policy_decision(p, "ex_ample.com", True), (False, "invalid_hostname"))
        self.assertEqual(_policy_decision(p, None, True), (False, "invalid_hostname"))

    def test_deny_overrides_allow(self):
        from agentgator.proxy import _policy_decision
        p = Policy(mode="allowlist", allow_domains=[".github.com"],
                   deny_domains=["secret.github.com"])
        self.assertEqual(_policy_decision(p, "secret.github.com", True), (False, "denied_domain"))
        self.assertEqual(_policy_decision(p, "api.github.com", True), (True, "in_allowlist"))

    def test_audit_mode(self):
        from agentgator.proxy import _policy_decision
        p = Policy(mode="audit")
        self.assertEqual(_policy_decision(p, "anything.example", True), (True, "audit_mode"))


if __name__ == "__main__":
    unittest.main()
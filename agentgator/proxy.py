"""Multi-threaded HTTP + HTTPS(CONNECT) egress proxy with policy enforcement,
live risk scoring, and structured JSONL audit logging."""
from __future__ import annotations

import http.client
import json
import os
import socket
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from agentgator.policy import Policy, normalize_host
from agentgator.risk import HistoryState, score_event

LOCALHOST_HOSTS = ("localhost", "127.0.0.1", "::1")
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "proxy-connection",
}


def _policy_decision(policy: Policy, host: str | None, always_allow_localhost: bool) -> tuple[bool, str]:
    """Return (allowed, reason) for a host under the policy.

    mode == "off" is strict-offline: ZERO external egress. Only loopback
    hosts are reachable (when always_allow_localhost); everything else is
    denied with reason "offline_mode".
    """
    norm = normalize_host(host)
    if policy.mode == "off":
        if always_allow_localhost and norm in LOCALHOST_HOSTS:
            return True, "localhost"
        return False, "offline_mode"
    if norm is None:
        return False, "invalid_hostname"
    if always_allow_localhost and norm in LOCALHOST_HOSTS:
        return True, "localhost"
    matcher = policy.matcher()
    if matcher.is_denied(norm):
        return False, "denied_domain"
    if policy.mode == "audit":
        return True, "audit_mode"
    # allowlist mode
    if matcher.is_allowed(norm):
        return True, "in_allowlist"
    return False, "not_in_allowlist"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AgentGator/1.0"
    timeout = 60  # reap idle keep-alive handler threads

    # ------------------------------------------------------------ plumbing
    @property
    def proxy(self) -> "EgressProxy":
        return self.server.proxy  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):  # silence stderr noise
        pass

    def handle_error(self, request, client_address):
        pass  # idle timeouts and closed peers are expected

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            self.close_connection = True

    # ------------------------------------------------------------ CONNECT
    def do_CONNECT(self):
        host, _, port_s = self.path.rpartition(":")
        try:
            port = int(port_s)
        except ValueError:
            self._send_json(400, {"error": "bad_connect_target", "target": self.path})
            return
        # Bracketed IPv6 literals (CONNECT [::1]:443): rpartition(":") splits
        # the port off; strip the brackets for the actual dial.
        dial_host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        allowed, reason = _policy_decision(self.proxy.policy, host, self.proxy.always_allow_localhost)
        if not allowed:
            self.proxy._record(self._event_base("CONNECT", host, port,
                                                f"https://{host}:{port}", None, 0),
                               action="DENY", reason=reason)
            self._send_json(403, {"error": "policy_denied", "host": host, "reason": reason})
            return
        try:
            upstream = socket.create_connection((dial_host, port), timeout=15)
        except OSError as exc:
            self.proxy._record(self._event_base("CONNECT", host, port,
                                                f"https://{host}:{port}", None, 0),
                               action="ERROR", reason=f"connect_failed:{exc.__class__.__name__}")
            self._send_json(502, {"error": "upstream_connect_failed", "host": host})
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        base = self._event_base("CONNECT", host, port, f"https://{host}:{port}", None, 0)
        self.proxy._pump_tunnel(self, upstream, base)

    # ------------------------------------------------------------ plain HTTP
    def _plain_request(self, method: str):
        started = time.monotonic()
        url = self.path
        parts = urlsplit(url)
        if not parts.netloc:
            self._send_json(400, {"error": "absolute_uri_required", "url": url})
            return
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        content_length = self.headers.get("Content-Length")
        length = int(content_length) if content_length and content_length.isdigit() else 0
        chunked = "chunked" in (self.headers.get("Transfer-Encoding") or "").lower()
        cap = self.proxy.policy.max_upload_bytes
        # Request headers feed secret scanning but are never persisted to disk.
        scan_headers = {k: v for k, v in self.headers.items()}

        allowed, reason = _policy_decision(self.proxy.policy, host, self.proxy.always_allow_localhost)
        event = self._event_base(method, host, port, url, length, 0)
        if not allowed:
            if chunked:
                self.close_connection = True  # never parse a denied chunked body
            elif length:  # drain unread body so keep-alive framing stays intact
                try:
                    self.rfile.read(min(length, 1 << 20))
                except OSError:
                    pass
                if length > (1 << 20):
                    self.close_connection = True
            self.proxy._record(event, action="DENY", reason=reason, scan_headers=scan_headers)
            self._send_json(403, {"error": "policy_denied", "host": host, "reason": reason})
            return
        if chunked:
            body, chunk_err = self._read_chunked(cap)
            if chunk_err:
                self.close_connection = True  # body was not fully read
                event["bytes_up"] = len(body)
                code = 413 if chunk_err == "upload_cap_exceeded" else 400
                self.proxy._record(event, action="DENY", reason=chunk_err,
                                   scan_headers=scan_headers)
                self._send_json(code, {"error": chunk_err,
                                       "max_upload_bytes": cap,
                                       "content_length": len(body)})
                return
            length = len(body)
            event["bytes_up"] = length
        else:
            if length > cap:
                self.close_connection = True  # do not drain a body over the cap
                self.proxy._record(event, action="DENY", reason="upload_cap_exceeded",
                                   scan_headers=scan_headers)
                self._send_json(413, {"error": "upload_cap_exceeded",
                                      "max_upload_bytes": cap,
                                      "content_length": length})
                return
            body = self.rfile.read(length) if length else b""
        bytes_down = 0
        status = 502
        try:
            conn = http.client.HTTPConnection(host, port, timeout=15)
            fwd_headers = {k: v for k, v in self.headers.items()
                           if k.lower() not in HOP_BY_HOP and k.lower() != "host"}
            # origin-form target must keep the query string
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            conn.request(method, target, body=body or None,
                         headers={**fwd_headers, "Host": parts.netloc})
            resp = conn.getresponse()
            resp_body = resp.read()
            bytes_down = len(resp_body)
            status = resp.status
            self.send_response(status)
            for k, v in resp.getheaders():
                if k.lower() not in HOP_BY_HOP and k.lower() != "transfer-encoding":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)
            conn.close()
        except OSError:
            try:
                self._send_json(502, {"error": "upstream_connect_failed", "host": host})
            except OSError:
                pass
            status = 502
        finally:
            event["bytes_down"] = bytes_down
            event["duration_ms"] = int((time.monotonic() - started) * 1000)
            self.proxy._record(event, action="ALLOW" if status < 400 else "ERROR",
                               reason=reason, status=status, scan_headers=scan_headers)

    def _read_chunked(self, cap: int) -> tuple[bytes, str | None]:
        """Read a chunked transfer body while enforcing `cap` bytes.

        Returns (body, error): error is None on success, otherwise
        "upload_cap_exceeded" or "malformed_chunked_body".
        """
        body = bytearray()
        while True:
            line = self.rfile.readline(65537)
            if not line:
                return bytes(body), "malformed_chunked_body"  # truncated mid-body
            size_s = line.split(b";", 1)[0].strip()
            try:
                size = int(size_s, 16)
            except ValueError:
                return bytes(body), "malformed_chunked_body"
            if size == 0:
                while True:  # consume trailers up to the blank line
                    trailer = self.rfile.readline(65537)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                if len(body) > cap:
                    return bytes(body), "upload_cap_exceeded"
                return bytes(body), None
            body += self.rfile.read(size)
            self.rfile.read(2)  # CRLF after chunk data
            if len(body) > cap:
                return bytes(body), "upload_cap_exceeded"

    def do_GET(self): self._plain_request("GET")
    def do_HEAD(self): self._plain_request("HEAD")
    def do_POST(self): self._plain_request("POST")
    def do_PUT(self): self._plain_request("PUT")
    def do_DELETE(self): self._plain_request("DELETE")
    def do_PATCH(self): self._plain_request("PATCH")
    def do_OPTIONS(self): self._plain_request("OPTIONS")

    # ------------------------------------------------------------ helpers
    def _event_base(self, method, host, port, url, bytes_up, bytes_down) -> dict:
        return {
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
            "agent": self.proxy.agent,
            "cwd": self.proxy.cwd,
            "mode": self.proxy.policy.mode,
            "method": method,
            "host": host,
            "port": port,
            "url": url,
            "bytes_up": bytes_up or 0,
            "bytes_down": bytes_down or 0,
            "session_id": self.proxy.session_id,
        }


class _SilentThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that suppresses noisy BrokenPipe/ConnectionReset tracebacks."""

    def handle_error(self, request, client_address):
        pass


class EgressProxy:
    """HTTP/HTTPS egress proxy bound to 127.0.0.1:<ephemeral>."""

    def __init__(self, policy: Policy, log_path: str | None = None,
                 always_allow_localhost: bool = True, agent: str = "agentgator",
                 cwd: str | None = None, session_id: str | None = None):
        self.policy = policy
        self.log_path = log_path
        self.always_allow_localhost = always_allow_localhost
        self.agent = agent
        self.cwd = cwd or os.getcwd()
        self.session_id = session_id or f"s-{int(time.time() * 1000):x}"
        self.history = HistoryState()
        self._log_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None
        # Per-session tallies for the stderr egress summary (never persisted).
        self.stats = {"events": 0, "allowed": 0, "blocked": 0,
                      "bytes_up": 0, "bytes_down": 0, "high_risk": 0}

    # ------------------------------------------------------------ lifecycle
    def start(self) -> int:
        server = _SilentThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        server.proxy = self
        self._server = server
        self.port = server.server_address[1]
        self._thread = threading.Thread(target=server.serve_forever,
                                        name=f"agentgator-proxy-{self.port}", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "EgressProxy":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    # ------------------------------------------------------------ logging
    def _record(self, event: dict, action: str, reason: str,
                status: int | None = None, tunnel: bool = False,
                scan_headers: dict | None = None) -> None:
        event["action"] = action
        event["reason"] = reason
        if status is not None:
            event["status"] = status
        if tunnel:
            event["tunnel"] = True
        # Headers may carry credentials: score with them, but never persist them.
        score_input = {**event, "headers": scan_headers} if scan_headers else event
        risk = score_event(score_input, self.history, self.policy.max_upload_bytes)
        event["risk_score"] = risk["score"]
        event["risk_level"] = risk["level"]
        event["risk_reasons"] = risk["reasons"]
        with self._log_lock:
            s = self.stats
            s["events"] += 1
            if action == "ALLOW":
                s["allowed"] += 1
            elif action == "DENY":
                s["blocked"] += 1
            s["bytes_up"] += int(event.get("bytes_up") or 0)
            s["bytes_down"] += int(event.get("bytes_down") or 0)
            if risk["level"] in ("HIGH", "CRITICAL"):
                s["high_risk"] += 1
        if self.log_path:
            line = json.dumps({k: v for k, v in event.items() if k != "headers"},
                              ensure_ascii=False, default=str) + "\n"
            with self._log_lock:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line)

    def egress_summary(self) -> str | None:
        """One-line session summary for stderr; None when nothing was requested."""
        s = self.stats
        if not s["events"]:
            return None
        return (f"[agentgator] egress summary: {s['allowed']} allowed "
                f"({s['bytes_up'] / 1024:.1f} KB up / {s['bytes_down'] / 1024:.1f} KB down), "
                f"{s['blocked']} blocked, {s['high_risk']} high+ risk")

    # ------------------------------------------------------------ tunneling
    def _pump_tunnel(self, handler: _Handler, upstream: socket.socket, base: dict) -> None:
        """Relay client<->upstream bytes; enforce the upload cap on client->server flow."""
        cap = self.policy.max_upload_bytes
        cap_exceeded = False
        started = time.monotonic()
        client = handler.connection
        client.settimeout(None)
        upstream.settimeout(None)
        up_counter = [0]
        down_counter = [0]

        def relay(src: socket.socket, dst: socket.socket, counter: list, is_upload: bool) -> None:
            nonlocal cap_exceeded
            try:
                while True:
                    chunk = src.recv(65536)
                    if not chunk:
                        break
                    counter[0] += len(chunk)
                    if is_upload and counter[0] > cap:
                        cap_exceeded = True
                        break
                    dst.sendall(chunk)
            except OSError:
                pass
            finally:
                # Unblock the opposite relay direction when this one ends.
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        try:
            t = threading.Thread(target=relay, args=(client, upstream, up_counter, True), daemon=True)
            t.start()
            relay(upstream, client, down_counter, False)
            t.join(timeout=2)
        finally:
            # Close BOTH sockets: leaking the upstream FD on every CONNECT
            # tunnel would exhaust the wrapper's file-descriptor budget.
            for sock in (client, upstream):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
            base["bytes_up"] = up_counter[0]
            base["bytes_down"] = down_counter[0]
            base["duration_ms"] = int((time.monotonic() - started) * 1000)
            self._record(base, action="DENY" if cap_exceeded else "ALLOW",
                         reason="upload_cap_exceeded" if cap_exceeded else "tunnel_closed",
                         tunnel=True)
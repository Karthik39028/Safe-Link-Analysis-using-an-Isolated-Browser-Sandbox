"""Minimal policy-enforcing Docker API gateway for SafeScope.

Replaces broad Docker socket proxies by enforcing an exact allow-list over
methods, paths, container names/IDs, and hardened container-create payloads
before relaying requests over AF_UNIX to /var/run/docker.sock.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from policy import GatewayConfig, GatewayPolicyError, authorize_request

MAX_REQUEST_BODY_BYTES = 256 * 1024
DOCKER_SOCKET_PATH = os.environ.get("DOCKER_SOCKET_PATH", "/var/run/docker.sock")

_CONFIG = GatewayConfig(
    allowed_image=os.environ.get("ALLOWED_SANDBOX_IMAGE", "safescope-sandbox:latest"),
    allowed_network=os.environ.get("ALLOWED_SANDBOX_NETWORK", "safescope_sandbox_internal"),
    allowed_user=os.environ.get("ALLOWED_SANDBOX_USER", "10001:10001"),
    max_memory_bytes=int(os.environ.get("MAX_SANDBOX_MEMORY_BYTES", str(2 * 1024 * 1024 * 1024))),
    max_pids=int(os.environ.get("MAX_SANDBOX_PIDS", "512")),
    name_prefix=os.environ.get("ALLOWED_CONTAINER_NAME_PREFIX", "safescope-scan-"),
)

_TRACKED_IDS_LOCK = threading.Lock()
_TRACKED_IDS: set[str] = set()

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


def _log(event: str, **fields: object) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "component": "docker_gateway",
        "event": event,
        **fields,
    }
    sys.stdout.write(json.dumps(record, ensure_ascii=True) + "\n")
    sys.stdout.flush()


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection talking directly to the Docker Unix domain socket."""

    def __init__(self, socket_path: str, timeout: int = 120) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _read_chunked(rfile: object, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        line = rfile.readline(65536)  # type: ignore[attr-defined]
        if not line:
            break
        size_token = line.split(b";", 1)[0].strip()
        if not size_token:
            continue
        chunk_size = int(size_token, 16)
        if chunk_size == 0:
            # Consume trailing headers until blank line
            while True:
                trailer = rfile.readline(65536)  # type: ignore[attr-defined]
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        total += chunk_size
        if total > max_bytes:
            raise GatewayPolicyError("request_body_too_large")
        data = rfile.read(chunk_size)  # type: ignore[attr-defined]
        chunks.append(data)
        rfile.readline(65536)  # type: ignore[attr-defined]  # trailing CRLF
    return b"".join(chunks)


def _track_created_id(body: bytes) -> None:
    try:
        data = json.loads(body.decode("utf-8"))
        cid = data.get("Id")
        if isinstance(cid, str) and len(cid) >= 12:
            with _TRACKED_IDS_LOCK:
                _TRACKED_IDS.add(cid.lower())
                _TRACKED_IDS.add(cid[:12].lower())
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass


def _evict_deleted_ref(raw_path: str) -> None:
    parts = [p for p in raw_path.split("?", 1)[0].split("/") if p]
    if parts:
        ref = parts[-1].lower()
        with _TRACKED_IDS_LOCK:
            _TRACKED_IDS.discard(ref)
            # Evict any matching full/short ID pair
            matching = [cid for cid in _TRACKED_IDS if cid.startswith(ref) or ref.startswith(cid)]
            for cid in matching:
                _TRACKED_IDS.discard(cid)


class DockerGatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Suppress default stderr HTTP access logs; structured JSON logging is used instead.
        return

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _read_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            return _read_chunked(self.rfile, MAX_REQUEST_BODY_BYTES)
        cl_raw = self.headers.get("Content-Length")
        if not cl_raw:
            return b""
        try:
            length = int(cl_raw)
        except ValueError as exc:
            raise GatewayPolicyError("invalid_content_length") from exc
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            raise GatewayPolicyError("request_body_too_large")
        return self.rfile.read(length) if length > 0 else b""

    def _handle(self) -> None:
        try:
            body = self._read_body()
            with _TRACKED_IDS_LOCK:
                snapshot = frozenset(_TRACKED_IDS)
            action = authorize_request(self.command, self.path, body, _CONFIG, snapshot)
        except GatewayPolicyError as exc:
            _log("denied", method=self.command, path=self.path.split("?", 1)[0][:200], reason=exc.reason)
            self._send_json(
                403,
                {"error": "forbidden_by_safescope_docker_gateway", "reason": exc.reason},
            )
            return
        except Exception as exc:
            _log("bad_request", method=self.command, error=type(exc).__name__)
            self._send_json(400, {"error": "invalid_request"})
            return

        conn = UnixHTTPConnection(DOCKER_SOCKET_PATH, timeout=120)
        try:
            fwd_headers: dict[str, str] = {}
            for key, val in self.headers.items():
                if key.lower() in _HOP_BY_HOP_HEADERS or key.lower() in ("host", "content-length"):
                    continue
                fwd_headers[key] = val
            if body:
                fwd_headers["Content-Length"] = str(len(body))
            fwd_headers["Connection"] = "close"

            conn.request(self.command, self.path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = b"" if (self.command == "HEAD" or resp.status == 204) else resp.read()

            if action == "container_create" and resp.status in (200, 201):
                _track_created_id(resp_body)
            elif action == "container_delete" and resp.status in (200, 204):
                _evict_deleted_ref(self.path)

            if action != "ping":
                _log("allowed", action=action, method=self.command, status=resp.status)

            self.send_response(resp.status, resp.reason)
            for key, val in resp.getheaders():
                kl = key.lower()
                if kl in _HOP_BY_HOP_HEADERS or kl == "content-length":
                    continue
                self.send_header(key, val)
            if self.command != "HEAD" and resp.status != 204:
                self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD" and resp.status != 204 and resp_body:
                self.wfile.write(resp_body)
        except OSError as exc:
            _log("upstream_error", action=action, error=type(exc).__name__)
            self._send_json(502, {"error": "docker_socket_unavailable"})
        finally:
            conn.close()

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


def main() -> int:
    host = os.environ.get("GATEWAY_LISTEN_HOST", "0.0.0.0")
    port = int(os.environ.get("GATEWAY_LISTEN_PORT", "2375"))
    _log(
        "started",
        listen=f"{host}:{port}",
        allowed_image=_CONFIG.allowed_image,
        allowed_network=_CONFIG.allowed_network,
        allowed_user=_CONFIG.allowed_user,
    )
    server = ThreadingHTTPServer((host, port), DockerGatewayHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

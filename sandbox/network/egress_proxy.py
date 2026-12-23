"""Hardened async HTTP/HTTPS CONNECT egress proxy with DNS pinning and SSRF blocking.

All isolated browser sandbox traffic is forced through this proxy over an internal Docker
network. Every request and redirect target resolves DNS once, validates ALL returned IPs,
and connects directly to the validated numeric IP (preventing DNS rebinding TOCTOU).
"""

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

from policy import EgressBlockedError, resolve_and_pin_target

LISTEN_HOST = os.getenv("EGRESS_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("EGRESS_LISTEN_PORT", "3128"))
CONNECT_TIMEOUT = float(os.getenv("EGRESS_CONNECT_TIMEOUT_SECONDS", "10"))
IDLE_TIMEOUT = float(os.getenv("EGRESS_IDLE_TIMEOUT_SECONDS", "25"))
ALLOW_TEST_TARGET = os.getenv("EGRESS_ALLOW_TEST_TARGET", "")


def _log(event: str, **fields: object) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "component": "egress_proxy",
        "event": event,
        **fields,
    }
    sys.stdout.write(json.dumps(record, default=str) + "\n")
    sys.stdout.flush()


async def _relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=IDLE_TIMEOUT)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _send_error(
    writer: asyncio.StreamWriter,
    status: str,
    message: str,
    block_reason: str | None = None,
) -> None:
    body = json.dumps({"blocked": block_reason is not None, "reason": message}).encode("utf-8")
    headers = [
        f"HTTP/1.1 {status}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if block_reason:
        headers.append(f"X-SafeScope-Block-Reason: {block_reason}")
    raw = ("\r\n".join(headers) + "\r\n\r\n").encode("latin-1") + body
    try:
        writer.write(raw)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


def _parse_connect_authority(target: str) -> tuple[str, int]:
    if target.startswith("["):
        end = target.find("]")
        if end == -1:
            raise ValueError("Invalid IPv6 CONNECT authority")
        host = target[1:end]
        rest = target[end + 1 :]
        if not rest.startswith(":"):
            return host, 443
        return host, int(rest[1:])
    if ":" not in target:
        return target, 443
    host, port_str = target.rsplit(":", 1)
    return host, int(port_str)


async def _handle_connect(
    target: str,
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    try:
        host, port = _parse_connect_authority(target)
    except ValueError:
        await _send_error(client_writer, "400 Bad Request", "Invalid CONNECT target")
        return

    try:
        pinned_ip = resolve_and_pin_target(host, port, allow_test_target=ALLOW_TEST_TARGET)
    except EgressBlockedError as exc:
        _log("blocked_connect", host=exc.host, port=exc.port, reason=exc.reason)
        await _send_error(
            client_writer,
            "403 Forbidden",
            f"Target blocked by SafeScope egress policy: {exc.reason}",
            block_reason=exc.reason,
        )
        return

    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(pinned_ip, port),
            timeout=CONNECT_TIMEOUT,
        )
    except (asyncio.TimeoutError, OSError) as exc:
        _log("connect_failed", host=host, port=port, error=type(exc).__name__)
        await _send_error(client_writer, "502 Bad Gateway", "Upstream connection failed")
        return

    _log("allowed_connect", host=host, port=port, pinned_ip=pinned_ip)
    client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await client_writer.drain()

    await asyncio.gather(
        _relay(client_reader, upstream_writer),
        _relay(upstream_reader, client_writer),
    )


async def _handle_http_forward(
    method: str,
    target_url: str,
    version: str,
    header_lines: list[bytes],
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    parsed = urlsplit(target_url)
    scheme = parsed.scheme.lower()
    if scheme != "http" or not parsed.hostname:
        await _send_error(
            client_writer,
            "403 Forbidden",
            "Only absolute http:// URLs are allowed for plain forwarding",
            block_reason="disallowed_scheme",
        )
        return

    host = parsed.hostname
    port = parsed.port or 80

    try:
        pinned_ip = resolve_and_pin_target(host, port, allow_test_target=ALLOW_TEST_TARGET)
    except EgressBlockedError as exc:
        _log("blocked_http", method=method, host=exc.host, port=exc.port, reason=exc.reason)
        await _send_error(
            client_writer,
            "403 Forbidden",
            f"Target blocked by SafeScope egress policy: {exc.reason}",
            block_reason=exc.reason,
        )
        return

    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(pinned_ip, port),
            timeout=CONNECT_TIMEOUT,
        )
    except (asyncio.TimeoutError, OSError) as exc:
        _log("http_upstream_failed", host=host, port=port, error=type(exc).__name__)
        await _send_error(client_writer, "502 Bad Gateway", "Upstream connection failed")
        return

    _log("allowed_http", method=method, host=host, port=port, pinned_ip=pinned_ip)

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    request_line = f"{method} {path} {version}\r\n".encode("latin-1")
    forwarded_headers = []
    for raw_line in header_lines:
        lower = raw_line.lower()
        if lower.startswith((b"proxy-connection:", b"proxy-authorization:")):
            continue
        forwarded_headers.append(raw_line)
    forwarded_headers.append(b"Connection: close")

    upstream_writer.write(
        request_line + b"\r\n".join(forwarded_headers) + b"\r\n\r\n"
    )
    await upstream_writer.drain()

    await asyncio.gather(
        _relay(client_reader, upstream_writer),
        _relay(upstream_reader, client_writer),
    )


async def _handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    try:
        request_line_raw = await asyncio.wait_for(client_reader.readline(), timeout=10)
        if not request_line_raw:
            client_writer.close()
            await client_writer.wait_closed()
            return

        # Health probe shortcut for container healthchecks (does NOT access upstream)
        parts = request_line_raw.decode("latin-1").strip().split(" ")
        if len(parts) != 3:
            await _send_error(client_writer, "400 Bad Request", "Malformed request line")
            return
        method, target, version = parts

        header_lines: list[bytes] = []
        while len(header_lines) < 128:
            line = await asyncio.wait_for(client_reader.readline(), timeout=10)
            if line in (b"\r\n", b"\n", b""):
                break
            header_lines.append(line.rstrip(b"\r\n"))

        if method.upper() == "GET" and target == "/health":
            body = b'{"status":"healthy","component":"egress_proxy"}'
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                + body
            )
            client_writer.write(resp)
            await client_writer.drain()
            client_writer.close()
            await client_writer.wait_closed()
            return

        if method.upper() == "CONNECT":
            await _handle_connect(target, client_reader, client_writer)
        else:
            await _handle_http_forward(
                method, target, version, header_lines, client_reader, client_writer
            )
    except Exception as exc:
        _log("client_error", error=type(exc).__name__)
        try:
            client_writer.close()
            await client_writer.wait_closed()
        except Exception:
            pass


async def main() -> None:
    server = await asyncio.start_server(_handle_client, LISTEN_HOST, LISTEN_PORT)
    _log(
        "started",
        listen=f"{LISTEN_HOST}:{LISTEN_PORT}",
        test_target_override_enabled=bool(ALLOW_TEST_TARGET),
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())

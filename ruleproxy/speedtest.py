"""Local loopback-proxy download/upload peak speed measurement using Python stdlib.

This module connects exclusively through Mihomo's dedicated authenticated
loopback speedtest listener to fixed public Cloudflare speed endpoints. It
never accepts user-supplied URLs, never changes system proxy settings, and
never runs external speedtest binaries.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import ssl
import threading
import time
from typing import Any


SPEEDTEST_HOST = "speed.cloudflare.com"
SPEEDTEST_PORT = 443
DOWNLOAD_PATH = "/__down?bytes=26214400"  # 25 MiB cap per stream
UPLOAD_PATH = "/__up"
DOWNLOAD_STREAMS = 2
UPLOAD_STREAMS = 2
DOWNLOAD_SECONDS = 4.0
UPLOAD_SECONDS = 4.0
CHUNK_SIZE = 65536
WINDOW_SECONDS = 0.5
WARMUP_SECONDS = 0.25
UPLOAD_BUFFER_SKIP_BYTES = 512 * 1024
UPLOAD_MAX_BYTES_PER_STREAM = 16 * 1024 * 1024
CONNECT_TIMEOUT = 10.0

_UPLOAD_CHUNK = b"0" * CHUNK_SIZE
_UPLOAD_FRAME = f"{CHUNK_SIZE:x}\r\n".encode("ascii") + _UPLOAD_CHUNK + b"\r\n"


def _proxy_auth_header(auth: tuple[str, str]) -> str:
    user, password = auth
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return "Basic " + token


class _PeakMeter:
    """Thread-safe cumulative byte timeline with bounded sliding-window peak."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total = 0
        self._samples: list[tuple[float, int]] = []

    def mark_start(self, now: float) -> None:
        with self._lock:
            if not self._samples:
                self._samples.append((now, 0))

    def record(self, nbytes: int, now: float) -> None:
        if nbytes <= 0:
            return
        with self._lock:
            if not self._samples:
                self._samples.append((now, 0))
            self._total += nbytes
            self._samples.append((now, self._total))

    @property
    def total_bytes(self) -> int:
        with self._lock:
            return self._total

    def peak_mbps(
        self,
        *,
        window: float = WINDOW_SECONDS,
        warmup: float = WARMUP_SECONDS,
        avg_mbps: float | None = None,
    ) -> float | None:
        with self._lock:
            samples = list(self._samples)
        if len(samples) < 2:
            return round(avg_mbps, 1) if avg_mbps is not None and avg_mbps > 0 else None
        t0 = samples[0][0]
        peak = 0.0
        left = 0
        for right in range(1, len(samples)):
            t_right, b_right = samples[right]
            if t_right - t0 < window:
                continue
            while left + 1 < right and (t_right - samples[left + 1][0]) >= window:
                left += 1
            t_left, b_left = samples[left]
            dt = t_right - t_left
            if dt >= window and t_left >= t0 + warmup:
                mbps = (b_right - b_left) * 8.0 / dt / 1_000_000.0
                if mbps > peak:
                    peak = mbps
        if peak <= 0.0:
            # Transfer finished before warmup + window; fall back to full span / avg.
            left = 0
            for right in range(1, len(samples)):
                t_right, b_right = samples[right]
                while left + 1 < right and (t_right - samples[left + 1][0]) >= window:
                    left += 1
                dt = t_right - samples[left][0]
                if dt >= window:
                    mbps = (b_right - samples[left][1]) * 8.0 / dt / 1_000_000.0
                    if mbps > peak:
                        peak = mbps
        if avg_mbps is not None and avg_mbps > peak:
            peak = avg_mbps
        return round(peak, 1) if peak > 0.0 else None


def _open_tunnel(
    proxy_port: int,
    proxy_auth: tuple[str, str],
    host: str,
    port: int,
    *,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
    use_tls: bool,
) -> http.client.HTTPConnection:
    if use_tls:
        context = ssl_context if ssl_context is not None else ssl.create_default_context()
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            "127.0.0.1", proxy_port, timeout=timeout, context=context
        )
    else:
        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
    conn.set_tunnel(host, port, headers={"Proxy-Authorization": _proxy_auth_header(proxy_auth)})
    return conn


def measure_download(
    proxy_port: int,
    proxy_auth: tuple[str, str],
    *,
    host: str = SPEEDTEST_HOST,
    port: int = SPEEDTEST_PORT,
    path: str = DOWNLOAD_PATH,
    streams: int = DOWNLOAD_STREAMS,
    duration: float = DOWNLOAD_SECONDS,
    timeout: float = CONNECT_TIMEOUT,
    ssl_context: ssl.SSLContext | None = None,
    use_tls: bool = True,
) -> dict[str, Any]:
    """Measure peak and average download throughput (Mbps) through the local proxy."""
    meter = _PeakMeter()
    start_lock = threading.Lock()
    body_start: list[float] = []
    body_end: list[float] = []
    deadline_holder: list[float] = []
    ok_streams = [0]

    def worker() -> None:
        conn = None
        try:
            conn = _open_tunnel(
                proxy_port, proxy_auth, host, port,
                timeout=timeout, ssl_context=ssl_context, use_tls=use_tls,
            )
            conn.request("GET", path, headers={
                "Host": host,
                "User-Agent": "RuleProxy-Speedtest/1.0",
                "Accept-Encoding": "identity",
                "Cache-Control": "no-store",
            })
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                return
            now = time.monotonic()
            with start_lock:
                if not body_start:
                    body_start.append(now)
                    deadline_holder.append(now + duration)
                    meter.mark_start(now)
                deadline = deadline_holder[0]
            received_any = False
            while time.monotonic() < deadline:
                chunk = response.read(CHUNK_SIZE)
                if not chunk:
                    break
                received_any = True
                stamp = time.monotonic()
                meter.record(len(chunk), stamp)
            if received_any:
                end_stamp = time.monotonic()
                with start_lock:
                    ok_streams[0] += 1
                    body_end.append(end_stamp)
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    with ThreadPoolExecutor(max_workers=max(1, streams)) as pool:
        futures = [pool.submit(worker) for _ in range(max(1, streams))]
        for fut in futures:
            fut.result()

    total_bytes = meter.total_bytes
    if ok_streams[0] == 0 or total_bytes <= 0 or not body_start or not body_end:
        return {"ok": False, "peak_mbps": None, "avg_mbps": None, "bytes": 0, "elapsed": 0.0}
    elapsed = max(max(body_end) - body_start[0], 0.05)
    avg_mbps = total_bytes * 8.0 / elapsed / 1_000_000.0
    peak_mbps = meter.peak_mbps(avg_mbps=avg_mbps)
    return {
        "ok": True,
        "peak_mbps": peak_mbps,
        "avg_mbps": round(avg_mbps, 1),
        "bytes": total_bytes,
        "elapsed": round(elapsed, 2),
    }


def measure_upload(
    proxy_port: int,
    proxy_auth: tuple[str, str],
    *,
    host: str = SPEEDTEST_HOST,
    port: int = SPEEDTEST_PORT,
    path: str = UPLOAD_PATH,
    streams: int = UPLOAD_STREAMS,
    duration: float = UPLOAD_SECONDS,
    max_bytes_per_stream: int = UPLOAD_MAX_BYTES_PER_STREAM,
    buffer_skip_bytes: int = UPLOAD_BUFFER_SKIP_BYTES,
    timeout: float = CONNECT_TIMEOUT,
    ssl_context: ssl.SSLContext | None = None,
    use_tls: bool = True,
) -> dict[str, Any]:
    """Measure server-confirmed peak and average upload throughput (Mbps)."""
    meter = _PeakMeter()
    state_lock = threading.Lock()
    send_start: list[float] = []
    ack_end: list[float] = []
    deadline_holder: list[float] = []
    acked_bytes = [0]
    ok_streams = [0]

    def worker() -> None:
        conn = None
        try:
            conn = _open_tunnel(
                proxy_port, proxy_auth, host, port,
                timeout=timeout, ssl_context=ssl_context, use_tls=use_tls,
            )
            conn.putrequest("POST", path)
            conn.putheader("Host", host)
            conn.putheader("User-Agent", "RuleProxy-Speedtest/1.0")
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Transfer-Encoding", "chunked")
            conn.putheader("Connection", "close")
            conn.endheaders()

            now = time.monotonic()
            with state_lock:
                if not send_start:
                    send_start.append(now)
                    deadline_holder.append(now + duration)
                deadline = deadline_holder[0]

            sent = 0
            while sent < max_bytes_per_stream and time.monotonic() < deadline:
                conn.send(_UPLOAD_FRAME)
                sent += CHUNK_SIZE
                if sent > buffer_skip_bytes:
                    meter.record(CHUNK_SIZE, time.monotonic())
            conn.send(b"0\r\n\r\n")
            response = conn.getresponse()
            response.read(4096)
            if not 200 <= response.status < 300:
                return
            done_at = time.monotonic()
            with state_lock:
                ok_streams[0] += 1
                acked_bytes[0] += sent
                ack_end.append(done_at)
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    with ThreadPoolExecutor(max_workers=max(1, streams)) as pool:
        futures = [pool.submit(worker) for _ in range(max(1, streams))]
        for fut in futures:
            fut.result()

    total_bytes = acked_bytes[0]
    if ok_streams[0] == 0 or total_bytes <= 0 or not send_start or not ack_end:
        return {"ok": False, "peak_mbps": None, "avg_mbps": None, "bytes": 0, "elapsed": 0.0}
    elapsed = max(max(ack_end) - send_start[0], 0.05)
    avg_mbps = total_bytes * 8.0 / elapsed / 1_000_000.0
    raw_peak = meter.peak_mbps(avg_mbps=avg_mbps)
    # Guard against residual local-buffer burst spikes exceeding server-ACKed transfer reality.
    if raw_peak is not None:
        peak_mbps = round(min(raw_peak, max(avg_mbps * 2.5, avg_mbps)), 1)
    else:
        peak_mbps = round(avg_mbps, 1)
    return {
        "ok": True,
        "peak_mbps": peak_mbps,
        "avg_mbps": round(avg_mbps, 1),
        "bytes": total_bytes,
        "elapsed": round(elapsed, 2),
    }


def run_speedtest(proxy_port: int, proxy_auth: tuple[str, str], **kwargs: Any) -> dict[str, Any]:
    """Run download peak then upload peak sequentially through the isolated proxy."""
    down = measure_download(proxy_port, proxy_auth, **kwargs)
    up = measure_upload(proxy_port, proxy_auth, **kwargs)
    return {
        "reachable": bool(down["ok"] or up["ok"]),
        "download_peak_mbps": down["peak_mbps"],
        "upload_peak_mbps": up["peak_mbps"],
        "download_avg_mbps": down["avg_mbps"],
        "upload_avg_mbps": up["avg_mbps"],
        "download_bytes": down["bytes"],
        "upload_bytes": up["bytes"],
    }

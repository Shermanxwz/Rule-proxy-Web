"""Local loopback-proxy speed, packet-loss, and jitter measurement using Python stdlib.

This module connects exclusively through Mihomo's dedicated authenticated
loopback speedtest listener to fixed public endpoints for throughput and
pure-UDP tunnel stability, and performs direct non-proxied TCP handshake
probes to the configured node server:port for TCP-entry nodes. It never
accepts user-supplied probe URLs, never changes system proxy settings, and
never runs external speedtest binaries.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import math
import socket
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

PURE_UDP_TYPES = frozenset({"hysteria", "hysteria2", "tuic", "wireguard"})
TCP_PROBE_COUNT = 12
TCP_PROBE_CONCURRENCY = 3
TCP_PROBE_TIMEOUT = 1.5
TCP_PROBE_STAGGER = 0.04
TUNNEL_PROBE_COUNT = 10
TUNNEL_PROBE_CONCURRENCY = 2
TUNNEL_PROBE_TIMEOUT = 2.5
TUNNEL_PROBE_STAGGER = 0.04
TUNNEL_PROBE_HOST = "www.gstatic.com"
TUNNEL_PROBE_PORT = 443
TUNNEL_PROBE_PATH = "/generate_204"
SYN_RETRANSMIT_FLOOR_MS = 950.0
SYN_RETRANSMIT_FAST_BASELINE_MS = 350.0
SYN_RETRANSMIT_RATIO = 3.0

_UPLOAD_CHUNK = b"0" * CHUNK_SIZE
_UPLOAD_FRAME = f"{CHUNK_SIZE:x}\r\n".encode("ascii") + _UPLOAD_CHUNK + b"\r\n"


def _proxy_auth_header(auth: tuple[str, str]) -> str:
    user, password = auth
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return "Basic " + token


def compute_loss_jitter_stats(
    samples_ms: list[float | None],
    total_probes: int | None = None,
    *,
    detect_syn_retransmit: bool = True,
) -> dict[str, Any]:
    """Compute packet loss (%) and RFC-style consecutive mean-abs-diff jitter (ms).

    For TCP handshake probes, initial SYN retransmissions often complete right
    around the OS RTO (~1000 ms) instead of timing out. When a node's normal
    baseline is fast (< 350 ms), samples >= max(950 ms, 3 * median_fast) are
    classified as SYN retransmission loss and excluded from clean jitter.
    """
    total = total_probes if total_probes is not None else len(samples_ms)
    if total <= 0:
        return {
            "loss_pct": None,
            "jitter_ms": None,
            "sent": 0,
            "received": 0,
            "lost": 0,
            "retransmit_spikes": 0,
        }

    valid: list[float] = [
        float(sample)
        for sample in samples_ms[:total]
        if sample is not None and not isinstance(sample, bool) and math.isfinite(sample) and sample >= 0.0
    ]

    retransmit_spikes = 0
    clean: list[float] = valid
    if detect_syn_retransmit and len(valid) >= 2:
        fast = sorted(rtt for rtt in valid if rtt < SYN_RETRANSMIT_FLOOR_MS)
        if fast and fast[0] < SYN_RETRANSMIT_FAST_BASELINE_MS:
            mid_idx = len(fast) // 2
            median_fast = (
                fast[mid_idx]
                if len(fast) % 2 == 1
                else (fast[mid_idx - 1] + fast[mid_idx]) / 2.0
            )
            threshold = max(SYN_RETRANSMIT_FLOOR_MS, median_fast * SYN_RETRANSMIT_RATIO)
            clean = []
            for rtt in valid:
                if rtt >= threshold:
                    retransmit_spikes += 1
                else:
                    clean.append(rtt)

    received = len(clean)
    lost = max(0, total - received)
    loss_pct = round(max(0.0, min(100.0, lost * 100.0 / total)), 1)
    jitter_ms: float | None = None
    if len(clean) >= 2:
        diffs = [abs(clean[idx] - clean[idx - 1]) for idx in range(1, len(clean))]
        jitter_ms = round(sum(diffs) / len(diffs), 1)

    return {
        "loss_pct": loss_pct,
        "jitter_ms": jitter_ms,
        "sent": total,
        "received": received,
        "lost": lost,
        "retransmit_spikes": retransmit_spikes,
    }


def resolve_node_targets(
    host: str,
    port: int,
    ip_version: str | None = None,
) -> list[tuple[int, tuple[Any, ...]]]:
    """Resolve TCP targets for a proxy node while respecting Mihomo ip-version."""
    if not isinstance(host, str) or not host.strip():
        return []
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return []
    pref = str(ip_version or "").strip().lower()
    if pref == "ipv4":
        family = socket.AF_INET
    elif pref == "ipv6":
        family = socket.AF_INET6
    else:
        family = socket.AF_UNSPEC
    try:
        infos = socket.getaddrinfo(host.strip(), port, family, socket.SOCK_STREAM)
    except OSError:
        return []

    seen: set[tuple[int, tuple[Any, ...]]] = set()
    targets: list[tuple[int, tuple[Any, ...]]] = []
    for fam, _socktype, _proto, _canon, sockaddr in infos:
        if fam not in (socket.AF_INET, socket.AF_INET6):
            continue
        item = (fam, sockaddr)
        if item not in seen:
            seen.add(item)
            targets.append(item)

    if pref == "ipv4-prefer":
        targets.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    elif pref == "ipv6-prefer":
        targets.sort(key=lambda item: 0 if item[0] == socket.AF_INET6 else 1)
    return targets


def _tcp_connect_once(
    target: tuple[int, tuple[Any, ...]],
    timeout: float,
) -> float | None:
    family, sockaddr = target
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        started = time.monotonic()
        sock.connect(sockaddr)
        return (time.monotonic() - started) * 1000.0
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def measure_tcp_loss_jitter(
    host: str,
    port: int,
    *,
    ip_version: str | None = None,
    count: int = TCP_PROBE_COUNT,
    concurrency: int = TCP_PROBE_CONCURRENCY,
    timeout: float = TCP_PROBE_TIMEOUT,
    stagger: float = TCP_PROBE_STAGGER,
) -> dict[str, Any]:
    """Measure packet loss (%) and jitter (ms) via direct TCP handshakes to node entry."""
    probe_count = max(1, int(count))
    targets = resolve_node_targets(host, port, ip_version)
    if not targets:
        stats = compute_loss_jitter_stats([None] * probe_count, probe_count)
        stats["probe_kind"] = "tcp"
        return stats

    # Select one stable reachable target (preferring ip-version order) on probe 0.
    active_target = targets[0]
    first_rtt = _tcp_connect_once(active_target, timeout)
    if first_rtt is None and len(targets) > 1:
        for candidate in targets[1:]:
            alt_rtt = _tcp_connect_once(candidate, timeout)
            if alt_rtt is not None:
                active_target = candidate
                first_rtt = alt_rtt
                break

    samples: list[float | None] = [None] * probe_count
    samples[0] = first_rtt

    if probe_count > 1:
        def worker(index: int) -> tuple[int, float | None]:
            if stagger > 0:
                time.sleep(min(stagger * ((index - 1) % max(1, concurrency)), 0.25))
            return index, _tcp_connect_once(active_target, timeout)

        with ThreadPoolExecutor(max_workers=max(1, min(concurrency, probe_count - 1))) as pool:
            futures = [pool.submit(worker, idx) for idx in range(1, probe_count)]
            for fut in futures:
                idx, rtt = fut.result()
                samples[idx] = rtt

    stats = compute_loss_jitter_stats(samples, probe_count, detect_syn_retransmit=True)
    stats["probe_kind"] = "tcp"
    return stats


def measure_tunnel_loss_jitter(
    proxy_port: int,
    proxy_auth: tuple[str, str],
    *,
    host: str = TUNNEL_PROBE_HOST,
    port: int = TUNNEL_PROBE_PORT,
    path: str = TUNNEL_PROBE_PATH,
    count: int = TUNNEL_PROBE_COUNT,
    concurrency: int = TUNNEL_PROBE_CONCURRENCY,
    timeout: float = TUNNEL_PROBE_TIMEOUT,
    stagger: float = TUNNEL_PROBE_STAGGER,
    ssl_context: ssl.SSLContext | None = None,
    use_tls: bool = True,
) -> dict[str, Any]:
    """Measure tunnel failure rate (%) and jitter (ms) for pure-UDP proxy protocols."""
    probe_count = max(1, int(count))
    samples: list[float | None] = [None] * probe_count

    def worker(index: int) -> tuple[int, float | None]:
        if stagger > 0 and index > 0:
            time.sleep(min(stagger * (index % max(1, concurrency)), 0.25))
        conn = None
        try:
            started = time.monotonic()
            conn = _open_tunnel(
                proxy_port,
                proxy_auth,
                host,
                port,
                timeout=timeout,
                ssl_context=ssl_context,
                use_tls=use_tls,
            )
            conn.request(
                "HEAD",
                path,
                headers={
                    "Host": host,
                    "User-Agent": "RuleProxy-Speedtest/1.0",
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            response.read(256)
            if 200 <= response.status < 400:
                return index, (time.monotonic() - started) * 1000.0
            return index, None
        except Exception:
            return index, None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    with ThreadPoolExecutor(max_workers=max(1, min(concurrency, probe_count))) as pool:
        futures = [pool.submit(worker, idx) for idx in range(probe_count)]
        for fut in futures:
            idx, rtt = fut.result()
            samples[idx] = rtt

    stats = compute_loss_jitter_stats(samples, probe_count, detect_syn_retransmit=False)
    stats["probe_kind"] = "tunnel"
    return stats


def probe_node_stability(
    node: dict[str, Any] | None,
    proxy_port: int,
    proxy_auth: tuple[str, str],
    **kwargs: Any,
) -> dict[str, Any]:
    """Route stability detection to direct TCP handshake or pure-UDP tunnel probe."""
    node_type = str((node or {}).get("type") or "").strip().lower()
    server = str((node or {}).get("server") or "").strip()
    port = (node or {}).get("port")
    valid_port = isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    if node_type in PURE_UDP_TYPES or not server or not valid_port:
        return measure_tunnel_loss_jitter(proxy_port, proxy_auth, **kwargs)
    return measure_tcp_loss_jitter(
        server,
        port,
        ip_version=(node or {}).get("ip-version"),
        **kwargs,
    )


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

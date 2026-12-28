// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

// Coordinates both streams. All timestamps are monotonic nanoseconds.
internal class Meter {
    private var start: Long? = null
    private var end = 0L
    private var total = 0L
    private var confirmed = 0L
    private val timeline = ArrayList<Pair<Long, Long>>()

    @Synchronized fun start(upload: Boolean, now: Long = System.nanoTime()): Long {
        if (start == null) {
            start = now
            if (!upload) timeline.add(now to 0L)
        }
        return start!! + 4_000_000_000L
    }

    // Per-stream fair sampling window so a slow second stream is not starved by the first,
    // bounded by an overall wall-clock cap from the earliest stream start.
    @Synchronized fun streamDeadline(
        upload: Boolean,
        now: Long = System.nanoTime(),
        windowNs: Long = 4_000_000_000L,
        maxCapNs: Long = 8_000_000_000L,
    ): Long {
        if (start == null) {
            start = now
            if (!upload) timeline.add(now to 0L)
        } else if (!upload && timeline.isEmpty()) {
            timeline.add(now to 0L)
        }
        return minOf(now + windowNs, start!! + maxCapNs)
    }

    @Synchronized fun record(count: Int, now: Long = System.nanoTime()) {
        total += count
        timeline.add(maxOf(timeline.lastOrNull()?.first ?: now, now) to total)
    }

    // Start the upload timing baseline once the first tunnel socket is ready,
    // excluding cold TCP+TLS handshake latency from throughput averages.
    @Synchronized fun markUploadStart(now: Long = System.nanoTime()) {
        if (timeline.isEmpty()) {
            start = now
            timeline.add(now to 0L)
        }
    }

    // Record bytes immediately after a server HTTP 2xx acknowledgement for fixed-length uploads.
    @Synchronized fun recordConfirmed(bytes: Long, now: Long = System.nanoTime()) {
        if (bytes <= 0L) return
        if (start == null) {
            start = now
            timeline.add(now to 0L)
        } else if (timeline.isEmpty()) {
            timeline.add(start!! to 0L)
        }
        total += bytes
        confirmed += bytes
        val stamp = maxOf(timeline.lastOrNull()?.first ?: now, now)
        timeline.add(stamp to total)
        end = maxOf(stamp, end)
    }

    @Synchronized fun finish(bytes: Long, now: Long = System.nanoTime()) {
        if (bytes > 0) {
            confirmed += bytes
            end = maxOf(now,end)
        }
    }

    @Synchronized fun peak(upload: Boolean): Double? {
        val begin = start ?: return null
        if (confirmed <= 0) return null
        val avg = confirmed * 8000.0 / (end - begin).coerceAtLeast(50_000_000L)
        val first = timeline.firstOrNull()?.first ?: return avg
        fun window(warmup: Long): Double {
            var left = 0
            var best = 0.0
            for (right in 1 until timeline.size) {
                val (time,bytes) = timeline[right]
                while (left + 1 < right && time - timeline[left + 1].first >= 500_000_000L) left++
                val (from,previous) = timeline[left]
                if (time - from >= 500_000_000L && from - first >= warmup)
                    best = maxOf(best, (bytes - previous) * 8000.0 / (time - from))
            }
            return best
        }
        val measured = window(250_000_000L).takeIf { it > 0 } ?: window(0)
        return maxOf(measured,avg).let { if (upload) minOf(it,avg*2.5) else it }
    }
}

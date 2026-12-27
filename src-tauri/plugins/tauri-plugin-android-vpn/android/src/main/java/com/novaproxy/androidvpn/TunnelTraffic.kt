package com.novaproxy.androidvpn

/** The VPN and Root services can overlap while one is being destroyed. */
internal class TunnelTraffic(private val running: () -> Boolean) {
    data class Sample(val up: Long = 0L, val down: Long = 0L, val supportsSpeed: Boolean = true) {
        // Without a Clash API this is a one-shot update. No periodic sample will retry it.
        fun mustRefresh(nameChanged: Boolean, preserveRates: Boolean): Boolean =
            !supportsSpeed || nameChanged || preserveRates
    }

    @Volatile
    var current = Sample()
        private set

    @Synchronized
    fun update(up: Long, down: Long, supportsSpeed: Boolean, preserveRates: Boolean): Sample? {
        if (!running()) return null
        current = when {
            !supportsSpeed -> Sample(supportsSpeed = false)
            preserveRates -> current.copy(supportsSpeed = true)
            else -> Sample(up.coerceAtLeast(0L), down.coerceAtLeast(0L))
        }
        return current
    }

    @Synchronized
    fun resetIfIdle() {
        if (!running()) current = Sample()
    }

    companion object {
        fun nodeLabel(value: String?): String? {
            val label = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            if (label.length <= 48) return label
            val end = label.offsetByCodePoints(0, minOf(48, label.codePointCount(0, label.length)))
            return label.substring(0, end)
        }

        internal fun formatRateText(upBps: Long, downBps: Long): String {
            return "↑ ${formatSingleRate(upBps)}  ↓ ${formatSingleRate(downBps)}"
        }

        private fun formatSingleRate(bps: Long): String {
            val safe = bps.coerceAtLeast(0L).toDouble()
            return when {
                safe < 1024.0 -> "${safe.toLong()} B/s"
                safe < 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.0f KB/s", safe / 1024.0)
                safe < 1024.0 * 1024.0 * 1024.0 -> String.format(
                    java.util.Locale.US,
                    "%.1f MB/s",
                    safe / (1024.0 * 1024.0)
                )
                else -> String.format(
                    java.util.Locale.US,
                    "%.2f GB/s",
                    safe / (1024.0 * 1024.0 * 1024.0)
                )
            }
        }
    }
}

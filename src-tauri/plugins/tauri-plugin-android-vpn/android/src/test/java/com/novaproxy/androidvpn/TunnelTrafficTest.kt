package com.novaproxy.androidvpn

import org.junit.Test

class TunnelTrafficTest {

    @Test
    fun handoverPreservesRatesUntilIdleAndIgnoresLateUpdates() {
        var running = true
        val traffic = TunnelTraffic { running }
        val sample = checkNotNull(traffic.update(-1, 200, true, false))
        check(sample == TunnelTraffic.Sample(0, 200, true))
        check(!sample.mustRefresh(false, false))
        check(sample.mustRefresh(true, false))
        check(sample.mustRefresh(false, true))
        check(traffic.update(5, 4, true, true) == sample)

        // An old service's onDestroy must not erase a live replacement's rates.
        traffic.resetIfIdle()
        check(traffic.current == sample)
        val once = checkNotNull(traffic.update(5, 4, false, true))
        check(once == TunnelTraffic.Sample(supportsSpeed = false))
        check(once.mustRefresh(false, false))

        running = false
        traffic.resetIfIdle()
        check(traffic.update(10, 20, false, false) == null)
        check(traffic.current == TunnelTraffic.Sample())
    }

    @Test
    fun nodeLabelKeepsWholeCodePoints() {
        check(TunnelTraffic.nodeLabel("  ") == null)
        val name = "甲".repeat(47) + "🌐"
        check(TunnelTraffic.nodeLabel("  ${name}乙 ") == name)
    }

    @Test
    fun ratesClampNegativeValuesAndScaleBinaryUnits() {
        check(TunnelTraffic.formatRateText(-1, 1023) == "↑ 0 B/s  ↓ 1023 B/s")
        check(TunnelTraffic.formatRateText(1024, 1L shl 20) == "↑ 1 KB/s  ↓ 1.0 MB/s")
        check(TunnelTraffic.formatRateText(1L shl 30, 0) == "↑ 1.00 GB/s  ↓ 0 B/s")
    }
}

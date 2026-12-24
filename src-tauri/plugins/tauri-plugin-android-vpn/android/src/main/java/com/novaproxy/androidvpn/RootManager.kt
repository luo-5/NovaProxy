package com.novaproxy.androidvpn

object RootManager {
    @Volatile
    var cached: Boolean? = null

    fun isRootAvailable(forceRefresh: Boolean = false): Boolean {
        if (!forceRefresh) {
            cached?.let { return it }
        }
        val result = try {
            RootShell.execWithTimeout(listOf("su", "-c", "id -u"), timeoutSeconds = 10L)
        } catch (_: Throwable) {
            cached = false
            return false
        }
        val lastLine = result.output
            .lineSequence()
            .map { it.trim() }
            .lastOrNull { it.isNotEmpty() }
        val available = result.code == 0 && lastLine == "0"
        cached = available
        return available
    }
}

package com.novaproxy.androidvpn

/** Only application-authored messages cross the bridge. Shell output and exception
 * details can include installed app identifiers, paths or the bridge's config. */
internal class TunnelFailure(message: String) : IllegalStateException(message) {
    companion object {
        fun describe(error: Throwable?, fallback: String): String = when (error) {
            is TunnelFailure -> error.message ?: fallback
            is SecurityException -> "系统拒绝了操作，请检查应用权限并重试"
            else -> fallback
        }

        fun rootSetup(code: Int): TunnelFailure = TunnelFailure(
            if (code < 0) "Root 隧道命令未能执行或已超时，请检查 Root 授权"
            else "Root 隧道启动失败（退出码 $code），请检查 Root 授权和路由设置"
        )
    }
}

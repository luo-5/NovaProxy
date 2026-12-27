package com.novaproxy.androidvpn

internal object TunnelApps {
    private val packagePattern = Regex("^[A-Za-z0-9._]+$")
    data class Target(val packageName: String, val uid: Int)

    fun validPackage(name: String): Boolean = packagePattern.matches(name)

    // Both Android VPN and Root routing operate on UIDs. Two packages may share one.
    fun targets(
        mode: String,
        packages: List<String>,
        ownPackage: String,
        ownUid: Int,
        installedUid: (String) -> Int?
    ): List<Target> {
        if (mode == "all") return emptyList()
        if (mode != "only" && mode != "bypass") throw TunnelFailure("分应用代理模式无效")
        val seen = mutableSetOf(ownUid)
        val result = packages.asSequence()
            .map(String::trim)
            .filter { it != ownPackage && validPackage(it) }
            .distinct()
            .mapNotNull { name ->
                val uid = installedUid(name) ?: return@mapNotNull null
                if (uid > 0 && seen.add(uid)) Target(name, uid) else null
            }
            .toList()
        if (mode == "only" && result.isEmpty()) throw TunnelFailure("请至少选择一个已安装且可代理的应用")
        return result
    }

    fun applyToVpn(
        mode: String,
        ownPackage: String,
        targets: List<Target>,
        allow: (String) -> Boolean,
        exclude: (String) -> Unit
    ) {
        if (mode == "only") {
            if (targets.count { allow(it.packageName) } == 0) {
                throw TunnelFailure("所选应用均无法加入 VPN，请重新选择")
            }
        } else {
            // A failed self-exemption must prevent establish(), never capture the proxy itself.
            exclude(ownPackage)
            for (target in targets) exclude(target.packageName)
        }
    }
}

#!/usr/bin/env bash
# Requires only the Kotlin/JVM compiler and a JRE, no Android SDK or Gradle.
set -euo pipefail
cd "$(dirname "$0")/../src-tauri/plugins/tauri-plugin-android-vpn/android/src"
out=$(mktemp -d)
trap 'rm -r -- "$out"' EXIT

# The marker lives outside the source set. Gradle always uses the real JUnit 4.
# Like JUnit, fail on empty suites and use a fresh instance for every method.
cat > "$out/Standalone.kt" <<'KOTLIN'
package org.junit

import java.lang.reflect.Modifier

@Target(AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.RUNTIME)
annotation class Test

fun main(files: Array<String>) {
    var count = 0
    for (file in files) {
        val name = file.substringAfterLast('/').removeSuffix(".kt")
        val suite = Class.forName("com.novaproxy.androidvpn.$name")
        val tests = suite.declaredMethods.filter { it.isAnnotationPresent(Test::class.java) }
        check(tests.isNotEmpty()) { "$name 未发现 @Test 方法" }
        for (test in tests.sortedBy { it.name }) {
            check(Modifier.isPublic(test.modifiers) && !Modifier.isStatic(test.modifiers) &&
                test.parameterCount == 0 && test.returnType == Void.TYPE) { "不符合 JUnit 4 规范的测试方法 $test" }
            test.invoke(suite.getConstructor().newInstance())
            count++
        }
        println("$name 通过 ${tests.size} 项")
    }
    check(count > 0)
    println("共通过 $count 个 @Test 方法")
}
KOTLIN

src=main/java/com/novaproxy/androidvpn
tests=(test/java/com/novaproxy/androidvpn/*Test.kt)
kotlinc -Werror "$src"/{RootTunnelRoutes,TunnelActions,TunnelApps,TunnelFailure,TunnelLifecycle,TunnelStarts,TunnelTraffic}.kt \
  "${tests[@]}" "$out/Standalone.kt" -include-runtime -d "$out/test.jar"
java -jar "$out/test.jar" "${tests[@]}"

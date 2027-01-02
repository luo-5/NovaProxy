package com.novaproxy.androidvpn

import android.content.Context
import android.os.Build
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.TimeUnit

object RootShell {
    data class Result(val code: Int, val output: String)

    private const val MAX_OUTPUT_BYTES = 256 * 1024

    internal fun shellSingleQuote(value: String): String {
        return "'" + value.replace("'", "'\"'\"'") + "'"
    }

    internal fun isSafeScriptName(name: String): Boolean {
        if (name.isBlank()) return false
        if (name.contains('/') || name.contains('\\') || name.contains("..")) return false
        if (name.any { it.code < 0x20 || it.code == 0x7f }) return false
        return true
    }

    internal fun execWithTimeout(command: List<String>, timeoutSeconds: Long): Result {
        val process = try {
            ProcessBuilder(command)
                .redirectErrorStream(true)
                .start()
        } catch (ex: Exception) {
            return Result(-1, ex.message ?: ex.javaClass.simpleName)
        }

        val outputBuffer = ByteArrayOutputStream()
        val readerThread = Thread({
            try {
                process.inputStream.use { input ->
                    val chunk = ByteArray(4096)
                    var total = 0
                    while (true) {
                        val read = input.read(chunk)
                        if (read <= 0) break
                        val remaining = MAX_OUTPUT_BYTES - total
                        if (remaining > 0) {
                            val toWrite = minOf(read, remaining)
                            synchronized(outputBuffer) {
                                outputBuffer.write(chunk, 0, toWrite)
                            }
                            total += toWrite
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }, "novaproxy-root-shell-read").apply {
            isDaemon = true
        }
        readerThread.start()

        var timedOut = false
        val exitCode: Int
        try {
            try {
                process.outputStream.close()
            } catch (_: Throwable) {
            }

            val waitSeconds = timeoutSeconds.coerceAtLeast(1L)
            var exited: Int? = null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    if (process.waitFor(waitSeconds, TimeUnit.SECONDS)) {
                        exited = process.exitValue()
                    } else {
                        timedOut = true
                    }
                } catch (_: InterruptedException) {
                    timedOut = true
                    Thread.currentThread().interrupt()
                }
            } else {
                val deadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(waitSeconds)
                while (exited == null) {
                    try {
                        exited = process.exitValue()
                    } catch (_: IllegalThreadStateException) {
                        if (System.nanoTime() >= deadlineNs) {
                            timedOut = true
                            break
                        }
                        try {
                            Thread.sleep(50L)
                        } catch (_: InterruptedException) {
                            timedOut = true
                            Thread.currentThread().interrupt()
                            break
                        }
                    }
                }
            }

            if (timedOut) {
                try {
                    process.destroy()
                } catch (_: Throwable) {
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    try {
                        process.destroyForcibly()
                    } catch (_: Throwable) {
                    }
                }
                exitCode = -1
            } else {
                exitCode = exited ?: -1
            }
        } finally {
            try {
                readerThread.join(1000L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            try {
                process.inputStream.close()
            } catch (_: Throwable) {
            }
            try {
                process.errorStream.close()
            } catch (_: Throwable) {
            }
            try {
                process.outputStream.close()
            } catch (_: Throwable) {
            }
        }

        val outputText = synchronized(outputBuffer) {
            outputBuffer.toString(Charsets.UTF_8.name())
        }
        return if (timedOut) {
            val prefix = "Command timed out after ${timeoutSeconds}s"
            Result(exitCode, if (outputText.isBlank()) prefix else "$prefix\n$outputText")
        } else {
            Result(exitCode, outputText)
        }
    }

    internal fun prepareScript(
        context: Context,
        name: String,
        script: String
    ): File {
        require(isSafeScriptName(name)) { "Rejected unsafe root script filename: $name" }
        val rootDir = File(context.filesDir, "root")
        if (!rootDir.exists()) {
            rootDir.mkdirs()
        }
        val canonicalRoot = rootDir.canonicalFile
        val candidate = File(canonicalRoot, name).canonicalFile
        val prefix = canonicalRoot.path.trimEnd(File.separatorChar) + File.separator
        require(candidate.path.startsWith(prefix)) {
            "Root script path escaped root directory: $name"
        }
        candidate.writeText(script.replace("\r\n", "\n"), Charsets.UTF_8)
        candidate.setReadable(true, true)
        candidate.setExecutable(true, true)
        return candidate
    }

    fun runScript(
        context: Context,
        name: String,
        script: String,
        timeoutSeconds: Long = 30L
    ): Result {
        if (!isSafeScriptName(name)) {
            return Result(-1, "Rejected unsafe root script filename: $name")
        }
        val scriptFile = try {
            prepareScript(context, name, script)
        } catch (ex: Exception) {
            return Result(-1, "Failed to prepare root script '$name': ${ex.message}")
        }

        val quotedPath = shellSingleQuote(scriptFile.canonicalPath)
        return execWithTimeout(listOf("su", "-c", "sh $quotedPath"), timeoutSeconds)
    }
}

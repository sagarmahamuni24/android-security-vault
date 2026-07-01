package com.sagarmahamuni.securityvault.core.security

import android.content.Context
import android.os.Build
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class RootDetector @Inject constructor(
    private val context: Context,
    private val logger: SecurityLogger
) {
    data class RootReport(
        val isRooted: Boolean,
        val riskLevel: RiskLevel,
        val detectedSignals: List<String>
    )

    enum class RiskLevel { CLEAN, LOW, MEDIUM, HIGH }

    fun detect(): RootReport {
        val signals = mutableListOf<String>()
        runCatching { if (checkSuBinary()) signals.add("SU_BINARY_FOUND") }
        runCatching { if (checkTestKeys()) signals.add("TEST_KEYS_BUILD") }
        runCatching { if (checkDangerousProps()) signals.add("DANGEROUS_SYSTEM_PROPS") }
        runCatching { if (checkRWSystemPaths()) signals.add("RW_SYSTEM_PATH") }
        runCatching { if (checkRootManagementApps()) signals.add("ROOT_APP_INSTALLED") }
        runCatching { if (checkSuperuserApk()) signals.add("SUPERUSER_APK") }

        val riskLevel = when (signals.size) {
            0 -> RiskLevel.CLEAN
            1 -> RiskLevel.LOW
            2, 3 -> RiskLevel.MEDIUM
            else -> RiskLevel.HIGH
        }

        val report = RootReport(
            isRooted = signals.isNotEmpty(),
            riskLevel = riskLevel,
            detectedSignals = signals
        )

        if (report.isRooted) {
            logger.logSecurityEvent("RootDetector", "Root signals detected", signals)
        }

        return report
    }

    private val SU_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/system/su", "/data/local/su", "/data/local/xbin/su",
        "/data/local/bin/su", "/system/sd/xbin/su"
    )

    private fun checkSuBinary(): Boolean = SU_PATHS.any { File(it).exists() }

    private fun checkTestKeys(): Boolean = Build.TAGS?.contains("test-keys") == true

    private val DANGEROUS_PROPS = mapOf(
        "ro.debuggable" to "1",
        "ro.secure" to "0"
    )

    private fun checkDangerousProps(): Boolean = DANGEROUS_PROPS.any { (prop, dangerousValue) ->
        runCatching {
            val process = Runtime.getRuntime().exec(arrayOf("getprop", prop))
            process.inputStream.bufferedReader().readLine()?.trim() == dangerousValue
        }.getOrDefault(false)
    }

    private val RW_PATHS = listOf("/system", "/system/bin", "/vendor/bin")

    private fun checkRWSystemPaths(): Boolean = RW_PATHS.any { path ->
        runCatching {
            val process = Runtime.getRuntime().exec(arrayOf("mount"))
            process.inputStream.bufferedReader().readLines()
                .any { it.contains("$path ") && it.contains(" rw,") }
        }.getOrDefault(false)
    }

    private val ROOT_APPS = listOf(
        "com.noshufou.android.su", "eu.chainfire.supersu",
        "com.koushikdutta.superuser", "com.topjohnwu.magisk",
        "com.kingroot.kinguser", "com.kingo.root"
    )

    private fun checkRootManagementApps(): Boolean = ROOT_APPS.any { pkg ->
        runCatching {
            context.packageManager.getPackageInfo(pkg, 0)
            true
        }.getOrDefault(false)
    }

    private val SUPERUSER_PATHS = listOf(
        "/system/app/Superuser.apk",
        "/system/app/SuperSU.apk",
        "/system/app/Magisk.apk"
    )

    private fun checkSuperuserApk(): Boolean = SUPERUSER_PATHS.any { File(it).exists() }
}

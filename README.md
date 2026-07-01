# 🔐 Android Security Vault

> Production-grade Android security patterns — Play Integrity API, Certificate Pinning, VAPT remediation, Runtime Root Detection, Secrets Management via CI/CD, and OkHttp Interceptor Auditing.

[![Kotlin](https://img.shields.io/badge/Kotlin-2.0-purple?logo=kotlin)](https://kotlinlang.org)
[![Android](https://img.shields.io/badge/Android-API%2026%2B-green?logo=android)](https://developer.android.com)
[![Architecture](https://img.shields.io/badge/Architecture-Clean%20%2B%20MVVM-blue)]()
[![Security](https://img.shields.io/badge/Security-VAPT%20Hardened-red)]()
[![License](https://img.shields.io/badge/License-MIT-brightgreen)](LICENSE)

---

## 🏦 Built for Fintech. Production-proven at Enterprise Scale.

This repository documents and implements the exact security patterns used in a **Honda India (HMSI) enterprise mobility platform** serving **20,000–30,000 active users** with **4,000–5,000 daily logins** — hardened through a full VAPT audit cycle.

---

## 🛡️ Security Modules

| Module | What It Does | Threat It Mitigates |
|---|---|---|
| **Play Integrity API** | Detects rooted/tampered devices | Device compromise, reverse engineering |
| **Certificate Pinning** | Validates server TLS certificate | MITM attacks, SSL stripping |
| **Runtime Root Detection** | Multi-layer root check | Privilege escalation, hooking frameworks |
| **Secrets Management** | CI/CD-injected secrets, zero hardcoded keys | Source code leakage, reverse engineering |
| **OkHttp Interceptor Audit** | Logs, validates, and secures all API traffic | Request tampering, data leakage |
| **Biometric Auth** | BiometricPrompt with fallback handling | Unauthorized access |
| **Encrypted Storage** | EncryptedSharedPreferences + Room encryption | Data at rest exposure |
| **Network Security Config** | Restricts cleartext, pins domains | Cleartext traffic, rogue Wi-Fi |

---

## 🏗️ Architecture

```
android-security-vault/
├── core/
│   ├── security/
│   │   ├── IntegrityChecker.kt          # Play Integrity API wrapper
│   │   ├── RootDetector.kt              # Multi-layer root detection
│   │   ├── CertificatePinner.kt         # OkHttp cert pinning
│   │   └── BiometricAuthManager.kt      # BiometricPrompt abstraction
│   ├── network/
│   │   ├── SecurityInterceptor.kt       # OkHttp audit interceptor
│   │   ├── DynamicBaseUrlInterceptor.kt # Production-proven URL routing
│   │   └── NetworkSecurityConfig.xml    # Domain pinning + cleartext block
│   ├── storage/
│   │   ├── SecurePreferences.kt         # EncryptedSharedPreferences wrapper
│   │   └── SecureDatabase.kt            # SQLCipher + Room integration
│   └── di/
│       └── SecurityModule.kt            # Hilt DI bindings
├── features/
│   ├── integrity/                       # Play Integrity flow
│   ├── certificate/                     # Pinning + validation
│   ├── secrets/                         # Secrets management patterns
│   └── biometric/                       # Auth flow
└── scripts/
    └── inject_secrets.sh                # CI/CD secret injection script
```

---

## 🔑 Key Implementations

### 1. Play Integrity API — Device Trust Verification

```kotlin
// core/security/IntegrityChecker.kt
class IntegrityChecker @Inject constructor(
    private val context: Context,
    private val integrityManager: IntegrityManager
) {
    sealed class IntegrityResult {
        object Trusted : IntegrityResult()
        data class Untrusted(val reason: String) : IntegrityResult()
        data class Error(val throwable: Throwable) : IntegrityResult()
    }

    suspend fun verifyDeviceIntegrity(nonce: String): IntegrityResult {
        return try {
            val request = IntegrityTokenRequest.newBuilder()
                .setNonce(nonce)
                .build()

            val tokenResponse = integrityManager
                .requestIntegrityToken(request)
                .await()

            val verdict = verifyTokenWithBackend(tokenResponse.token())

            when {
                verdict.deviceIntegrity.deviceRecognitionVerdict
                    .contains(DeviceRecognitionVerdict.MEETS_DEVICE_INTEGRITY) -> {
                    IntegrityResult.Trusted
                }
                else -> IntegrityResult.Untrusted("Device does not meet integrity requirements")
            }
        } catch (e: IntegrityServiceException) {
            IntegrityResult.Error(e)
        }
    }
}
```

### 2. Runtime Root Detection — Multi-Layer

```kotlin
// core/security/RootDetector.kt
class RootDetector @Inject constructor(private val context: Context) {

    data class RootReport(
        val isRooted: Boolean,
        val detectedSignals: List<String>
    )

    fun detect(): RootReport {
        val signals = mutableListOf<String>()

        if (checkSuperuserApk()) signals.add("superuser_apk")
        if (checkSuBinary()) signals.add("su_binary")
        if (checkDangerousProps()) signals.add("dangerous_props")
        if (checkRWPaths()) signals.add("rw_system_paths")
        if (checkTestKeys()) signals.add("test_keys_build")
        if (checkRootManagementApps()) signals.add("root_management_app")

        return RootReport(
            isRooted = signals.isNotEmpty(),
            detectedSignals = signals
        )
    }

    private fun checkSuBinary(): Boolean {
        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su",
            "/sbin/su", "/data/local/su", "/data/local/xbin/su"
        )
        return suPaths.any { File(it).exists() }
    }

    private fun checkTestKeys(): Boolean =
        Build.TAGS?.contains("test-keys") == true

    private fun checkDangerousProps(): Boolean {
        val dangerousProps = mapOf(
            "ro.debuggable" to "1",
            "ro.secure" to "0"
        )
        return dangerousProps.any { (key, value) ->
            runCatching {
                val process = Runtime.getRuntime().exec(arrayOf("getprop", key))
                process.inputStream.bufferedReader().readLine()?.trim() == value
            }.getOrDefault(false)
        }
    }

    private fun checkRWPaths(): Boolean {
        val rwPaths = listOf("/system", "/system/bin", "/system/sbin", "/vendor/bin")
        return rwPaths.any { path ->
            runCatching {
                val process = Runtime.getRuntime().exec(arrayOf("mount"))
                process.inputStream.bufferedReader().readLines()
                    .any { it.contains(path) && it.contains("rw,") }
            }.getOrDefault(false)
        }
    }

    private fun checkSuperuserApk(): Boolean {
        val packages = listOf(
            "com.noshufou.android.su", "com.koushikdutta.superuser",
            "eu.chainfire.supersu", "com.topjohnwu.magisk"
        )
        return packages.any { pkg ->
            runCatching {
                context.packageManager.getPackageInfo(pkg, 0)
                true
            }.getOrDefault(false)
        }
    }

    private fun checkRootManagementApps(): Boolean {
        val apps = listOf("com.kingroot.kinguser", "com.kingo.root", "com.smedialink.oneclickroot")
        return apps.any { pkg ->
            runCatching {
                context.packageManager.getPackageInfo(pkg, 0)
                true
            }.getOrDefault(false)
        }
    }
}
```

### 3. OkHttp Security Interceptor — Audit Chain

```kotlin
// core/network/SecurityInterceptor.kt
class SecurityInterceptor @Inject constructor(
    private val rootDetector: RootDetector,
    private val integrityChecker: IntegrityChecker,
    private val logger: SecurityLogger
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()

        // Block requests from rooted devices for sensitive endpoints
        if (isSensitiveEndpoint(request.url.toString())) {
            val rootReport = rootDetector.detect()
            if (rootReport.isRooted) {
                logger.logSecurityEvent("BLOCKED_ROOTED_DEVICE", rootReport.detectedSignals)
                throw SecurityException("Request blocked: compromised device detected")
            }
        }

        // Audit outgoing request headers
        val auditedRequest = request.newBuilder()
            .removeHeader("X-Internal-Token") // Never leak internal tokens
            .build()

        val response = chain.proceed(auditedRequest)

        // Audit response for security headers
        auditResponseHeaders(response)

        return response
    }

    private fun isSensitiveEndpoint(url: String): Boolean =
        url.contains("/payment") || url.contains("/auth") || url.contains("/kyc")

    private fun auditResponseHeaders(response: Response) {
        val missingHeaders = mutableListOf<String>()
        if (response.header("X-Content-Type-Options") == null) missingHeaders.add("X-Content-Type-Options")
        if (response.header("X-Frame-Options") == null) missingHeaders.add("X-Frame-Options")
        if (missingHeaders.isNotEmpty()) {
            logger.logSecurityWarning("MISSING_SECURITY_HEADERS", missingHeaders)
        }
    }
}
```

### 4. Secrets Management — Zero Hardcoded Keys

```kotlin
// core/security/SecretsProvider.kt
/**
 * PATTERN: Never hardcode secrets. Inject via CI/CD.
 *
 * In build.gradle.kts:
 *   buildConfigField("String", "API_KEY", "\"${System.getenv("API_KEY") ?: ""}\"")
 *
 * In GitHub Actions / Jenkins:
 *   env:
 *     API_KEY: ${{ secrets.API_KEY }}
 */
object SecretsProvider {
    // ✅ Safe: injected at build time via CI/CD environment variable
    val apiKey: String get() = BuildConfig.API_KEY

    // ✅ Safe: loaded from encrypted keystore at runtime
    fun loadFromKeystore(alias: String): String? {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        return runCatching {
            val entry = keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry
            // decrypt and return
            entry?.secretKey?.encoded?.toString(Charsets.UTF_8)
        }.getOrNull()
    }
}
```

### 5. DynamicBaseUrlInterceptor — Production War Story Fix

```kotlin
// core/network/DynamicBaseUrlInterceptor.kt
/**
 * PRODUCTION BUG FIXED:
 * Silent API routing failure — requests were silently falling through
 * to wrong base URL when environment config changed at runtime.
 * 
 * Root cause: URL replacement was non-atomic; race condition
 * between config update and in-flight requests.
 *
 * Fix: AtomicReference for thread-safe URL swapping + 
 *      backend proxy as zero-downtime bridge during locked release window.
 */
class DynamicBaseUrlInterceptor @Inject constructor(
    private val configProvider: BaseUrlConfigProvider
) : Interceptor {

    // AtomicReference prevents race condition on URL swap
    private val baseUrl = AtomicReference(configProvider.getBaseUrl())

    fun updateBaseUrl(newUrl: String) {
        baseUrl.set(newUrl)
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        val originalRequest = chain.request()
        val currentBaseUrl = baseUrl.get()

        val newUrl = originalRequest.url.newBuilder()
            .scheme(currentBaseUrl.toHttpUrl().scheme)
            .host(currentBaseUrl.toHttpUrl().host)
            .port(currentBaseUrl.toHttpUrl().port)
            .build()

        val newRequest = originalRequest.newBuilder()
            .url(newUrl)
            .build()

        return chain.proceed(newRequest)
    }
}
```

---

## 🔒 Network Security Config

```xml
<!-- res/xml/network_security_config.xml -->
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <!-- Block all cleartext traffic in production -->
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>

    <!-- Certificate pinning for API domain -->
    <domain-config>
        <domain includeSubdomains="true">api.yourapp.com</domain>
        <pin-set expiration="2026-12-31">
            <!-- Primary pin: SHA-256 of SubjectPublicKeyInfo -->
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
            <!-- Backup pin -->
            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
```

---

## ⚙️ CI/CD Secret Injection (GitHub Actions)

```yaml
# .github/workflows/secure-build.yml
name: Secure Build

on: [push, pull_request]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Inject secrets into build environment
        env:
          API_KEY: ${{ secrets.API_KEY }}
          INTEGRITY_KEY: ${{ secrets.PLAY_INTEGRITY_KEY }}
          KEYSTORE_PASSWORD: ${{ secrets.KEYSTORE_PASSWORD }}
        run: |
          # Secrets are injected as env vars — never written to disk
          echo "Secrets injected securely"

      - name: Build with secret injection
        run: ./gradlew assembleRelease
        env:
          API_KEY: ${{ secrets.API_KEY }}
```

---

## 🧪 Security Test Coverage

```kotlin
// Testing root detection
@Test
fun `root detection returns correct signals on clean device`() {
    val detector = RootDetector(context)
    val report = detector.detect()
    assertFalse(report.isRooted)
    assertTrue(report.detectedSignals.isEmpty())
}

// Testing interceptor blocks rooted device
@Test
fun `security interceptor throws on rooted device for sensitive endpoint`() {
    val mockDetector = mockk<RootDetector> {
        every { detect() } returns RootReport(true, listOf("su_binary"))
    }
    val interceptor = SecurityInterceptor(mockDetector, mockIntegrityChecker, mockLogger)
    assertThrows<SecurityException> {
        interceptor.intercept(buildMockChain("/payment/initiate"))
    }
}
```

---

## 📊 VAPT Remediation Checklist

This project was built from a real VAPT audit. Here's what was fixed:

- [x] Hardcoded API keys migrated to CI/CD environment injection
- [x] Play Integrity API implemented for device attestation
- [x] OkHttp interceptor chain audited for data leakage
- [x] Certificate pinning added for all production endpoints
- [x] Root/emulator detection implemented
- [x] Network Security Config enforcing no cleartext
- [x] EncryptedSharedPreferences replacing plain SharedPreferences
- [x] Sensitive data removed from logs and crash reports
- [x] DynamicBaseUrlInterceptor race condition patched

---

## 🚀 Getting Started

```bash
git clone https://github.com/sagarmahamuni24/android-security-vault
cd android-security-vault

# Set up local secrets (never commit this file)
cp secrets.properties.template secrets.properties
# Edit secrets.properties with your local values

./gradlew assembleDebug
```

---

## 🙋 Author

**Sagar Mahamuni** — Senior Android Engineer | 8+ Years
Fintech · Enterprise Mobility · Security Hardening

[![LinkedIn](https://img.shields.io/badge/LinkedIn-sagarmahamuni-blue?logo=linkedin)](https://linkedin.com/in/sagarmahamuni)
[![GitHub](https://img.shields.io/badge/GitHub-sagarmahamuni24-black?logo=github)](https://github.com/sagarmahamuni24)

---

> ⭐ Star this repo if it helped you harden your Android app.
> Real patterns. Production-proven. Zero fluff.

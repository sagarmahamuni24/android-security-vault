package com.sagarmahamuni.securityvault.core.network

import com.sagarmahamuni.securityvault.core.security.RootDetector
import com.sagarmahamuni.securityvault.core.security.SecurityLogger
import okhttp3.Interceptor
import okhttp3.Response
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SecurityInterceptor @Inject constructor(
    private val rootDetector: RootDetector,
    private val logger: SecurityLogger
) : Interceptor {

    companion object {
        private val SENSITIVE_PATHS = setOf("payment", "auth", "kyc", "transaction", "wallet", "otp")
        private val HEADERS_TO_STRIP = setOf("X-Internal-Token", "X-Debug-Info", "Authorization-Debug")
        private val REQUIRED_RESPONSE_HEADERS = setOf("X-Content-Type-Options", "X-Frame-Options")
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()

        // 1. Block compromised devices on sensitive endpoints
        if (isSensitiveEndpoint(request.url.pathSegments)) {
            val rootReport = rootDetector.detect()
            if (rootReport.riskLevel == RootDetector.RiskLevel.HIGH) {
                logger.logSecurityEvent(
                    "SecurityInterceptor", "REQUEST_BLOCKED",
                    rootReport.detectedSignals
                )
                throw SecurityException("Blocked: compromised device [${rootReport.detectedSignals}]")
            }
        }

        // 2. Strip dangerous headers
        val sanitizedRequest = request.newBuilder().apply {
            HEADERS_TO_STRIP.forEach { header ->
                if (request.header(header) != null) {
                    removeHeader(header)
                    logger.logEvent("SecurityInterceptor", "Stripped: $header")
                }
            }
        }.build()

        val response = chain.proceed(sanitizedRequest)

        // 3. Audit response headers
        val missing = REQUIRED_RESPONSE_HEADERS.filter { response.header(it) == null }
        if (missing.isNotEmpty()) {
            logger.logSecurityWarning("SecurityInterceptor", "MISSING_HEADERS", missing)
        }

        return response
    }

    private fun isSensitiveEndpoint(segments: List<String>): Boolean =
        segments.any { s -> SENSITIVE_PATHS.any { s.contains(it, ignoreCase = true) } }
}

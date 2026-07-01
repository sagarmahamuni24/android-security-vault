package com.sagarmahamuni.securityvault.core.security

import com.google.android.play.core.integrity.IntegrityManager
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.IntegrityTokenResponse
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class IntegrityChecker @Inject constructor(
    private val integrityManager: IntegrityManager,
    private val logger: SecurityLogger
) {
    sealed class IntegrityResult {
        object Trusted : IntegrityResult()
        data class Untrusted(val reason: String) : IntegrityResult()
        data class Error(val message: String) : IntegrityResult()
    }

    /**
     * Request a Play Integrity token for the given nonce.
     * Send tokenResponse.token() to YOUR backend for verification with Google.
     * Never trust the verdict on-device — always verify server-side.
     */
    fun requestToken(
        nonce: String,
        onSuccess: (IntegrityTokenResponse) -> Unit,
        onFailure: (Exception) -> Unit
    ) {
        val request = IntegrityTokenRequest.builder()
            .setNonce(nonce)
            .build()

        integrityManager.requestIntegrityToken(request)
            .addOnSuccessListener { response ->
                logger.logEvent("IntegrityChecker", "Token received")
                onSuccess(response)
            }
            .addOnFailureListener { exception ->
                logger.logError("IntegrityChecker", "Token request failed", exception)
                onFailure(exception)
            }
    }
}

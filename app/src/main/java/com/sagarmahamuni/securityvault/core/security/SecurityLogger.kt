package com.sagarmahamuni.securityvault.core.security

import android.util.Log
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SecurityLogger @Inject constructor() {

    fun logEvent(tag: String, message: String) {
        Log.d("SecurityVault[$tag]", message)
    }

    fun logSecurityEvent(tag: String, event: String, details: List<String>) {
        Log.w("SecurityVault[$tag]", "SECURITY EVENT: $event | Details: $details")
    }

    fun logSecurityWarning(tag: String, warning: String, details: List<String>) {
        Log.w("SecurityVault[$tag]", "WARNING: $warning | Details: $details")
    }

    fun logError(tag: String, message: String, throwable: Throwable? = null) {
        Log.e("SecurityVault[$tag]", message, throwable)
    }
}

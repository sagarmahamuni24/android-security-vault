package com.sagarmahamuni.securityvault.core.network

import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Interceptor
import okhttp3.Response
import java.util.concurrent.atomic.AtomicReference
import javax.inject.Inject
import javax.inject.Singleton

/**
 * War story fix: production silent routing failure caused by non-atomic
 * URL swap across threads. Fixed using AtomicReference for thread-safe
 * base URL updates with zero downtime.
 */
@Singleton
class DynamicBaseUrlInterceptor @Inject constructor(
    configProvider: BaseUrlConfigProvider
) : Interceptor {

    private val baseUrl = AtomicReference(configProvider.getBaseUrl())

    fun updateBaseUrl(newUrl: String) {
        baseUrl.set(newUrl.trimEnd('/'))
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val current = baseUrl.get().toHttpUrl()
        val newUrl = original.url.newBuilder()
            .scheme(current.scheme).host(current.host).port(current.port)
            .build()
        return chain.proceed(original.newBuilder().url(newUrl).build())
    }
}

interface BaseUrlConfigProvider {
    fun getBaseUrl(): String
}

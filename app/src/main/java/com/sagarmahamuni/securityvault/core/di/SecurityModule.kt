package com.sagarmahamuni.securityvault.core.di

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.sagarmahamuni.securityvault.BuildConfig
import com.sagarmahamuni.securityvault.core.network.BaseUrlConfigProvider
import com.sagarmahamuni.securityvault.core.network.DynamicBaseUrlInterceptor
import com.sagarmahamuni.securityvault.core.network.SecurityInterceptor
import com.sagarmahamuni.securityvault.core.security.RootDetector
import com.sagarmahamuni.securityvault.core.security.SecurityLogger
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import java.util.concurrent.TimeUnit
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object SecurityModule {

    @Provides
    @Singleton
    fun provideIntegrityManager(@ApplicationContext context: Context) =
        IntegrityManagerFactory.create(context)

    @Provides
    @Singleton
    fun provideRootDetector(@ApplicationContext context: Context, logger: SecurityLogger) =
        RootDetector(context, logger)

    @Provides
    @Singleton
    fun provideBaseUrlConfigProvider(): BaseUrlConfigProvider = object : BaseUrlConfigProvider {
        override fun getBaseUrl() = "https://api.securityvault.com"
    }

    @Provides
    @Singleton
    fun provideSecurityInterceptor(rootDetector: RootDetector, logger: SecurityLogger) =
        SecurityInterceptor(rootDetector, logger)

    @Provides
    @Singleton
    fun provideDynamicBaseUrlInterceptor(configProvider: BaseUrlConfigProvider) =
        DynamicBaseUrlInterceptor(configProvider)

    @Provides
    @Singleton
    fun provideOkHttpClient(
        securityInterceptor: SecurityInterceptor,
        dynamicBaseUrlInterceptor: DynamicBaseUrlInterceptor
    ): OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(dynamicBaseUrlInterceptor)
        .addInterceptor(securityInterceptor)
        .addInterceptor(HttpLoggingInterceptor().apply {
            level = if (BuildConfig.DEBUG) HttpLoggingInterceptor.Level.BODY
                    else HttpLoggingInterceptor.Level.NONE
        })
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()
}

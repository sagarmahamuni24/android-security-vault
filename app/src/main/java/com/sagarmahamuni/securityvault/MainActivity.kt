package com.sagarmahamuni.securityvault

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.sagarmahamuni.securityvault.features.integrity.presentation.SecurityDashboardScreen
import com.sagarmahamuni.securityvault.ui.theme.SecurityVaultTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            SecurityVaultTheme {
                SecurityDashboardScreen()
            }
        }
    }
}

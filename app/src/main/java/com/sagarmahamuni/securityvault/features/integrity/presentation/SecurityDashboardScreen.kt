package com.sagarmahamuni.securityvault.features.integrity.presentation

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import com.sagarmahamuni.securityvault.core.security.RootDetector
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject

@HiltViewModel
class SecurityDashboardViewModel @Inject constructor(
    private val rootDetector: RootDetector
) : ViewModel() {

    var report by mutableStateOf<RootDetector.RootReport?>(null)
        private set

    fun runCheck() {
        report = rootDetector.detect()
    }
}

@Composable
fun SecurityDashboardScreen(viewModel: SecurityDashboardViewModel = hiltViewModel()) {
    Scaffold(
        topBar = { TopAppBar(title = { Text("Security Vault") }) }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(64.dp))

            Text("Device Integrity Check", style = MaterialTheme.typography.titleLarge)

            Button(onClick = { viewModel.runCheck() }) {
                Text("Run Security Scan")
            }

            viewModel.report?.let { report ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text("Status: ${if (report.isRooted) "⚠️ At Risk" else "✅ Clean"}")
                        Text("Risk Level: ${report.riskLevel}")
                        if (report.detectedSignals.isNotEmpty()) {
                            Text("Signals: ${report.detectedSignals.joinToString(", ")}")
                        }
                    }
                }
            }
        }
    }
}

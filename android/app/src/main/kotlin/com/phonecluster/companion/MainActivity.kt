package com.phonecluster.companion

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.phonecluster.companion.state.CompanionViewModel
import com.phonecluster.companion.ui.ConnectScreen
import com.phonecluster.companion.ui.MainScaffold
import com.phonecluster.companion.ui.theme.PhoneClusterCompanionTheme

class MainActivity : ComponentActivity() {
    @OptIn(ExperimentalComposeUiApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val viewModel: CompanionViewModel = viewModel()
            val state by viewModel.state.collectAsStateWithLifecycle()

            PhoneClusterCompanionTheme(themeMode = state.themeMode) {
                Surface(
                    modifier = Modifier
                        .fillMaxSize()
                        .semantics { testTagsAsResourceId = true },
                    color = MaterialTheme.colorScheme.background,
                ) {
                    if (state.isUnlocked) {
                        MainScaffold(state = state, viewModel = viewModel)
                    } else {
                        ConnectScreen(
                            state = state,
                            onUrlChange = viewModel::onMasterUrlChange,
                            onTokenChange = viewModel::onTokenChange,
                            onRememberChange = viewModel::onRememberConnectionChange,
                            onQuickUrl = viewModel::applyQuickUrl,
                            onConnect = viewModel::connectAndUnlock,
                        )
                    }
                }
            }
        }
    }
}

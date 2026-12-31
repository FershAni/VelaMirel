package app.velamirel.client.ui.screens

import app.velamirel.client.R
import app.velamirel.client.core.warpStartFailureLabel
import app.velamirel.client.core.warpFailureCode
import org.junit.Assert.assertEquals
import org.junit.Test

class HomeConnectionErrorTest {
    @Test fun startupKeepsTheRecoveryStepSpecificToTheFailure() {
        assertEquals(R.string.awg_start_missing_profile, warpStartFailureLabel("missing_profile", "timeout"))
        assertEquals(R.string.awg_start_setup_failed, warpStartFailureLabel("config_failed", "network"))
        assertEquals(R.string.warp_reg_network, warpStartFailureLabel("registration_failed", "Registration network error"))
        assertEquals(R.string.warp_reg_timeout, warpStartFailureLabel("registration_failed", "tcp timed out"))
        assertEquals(R.string.warp_reg_dns, warpStartFailureLabel("registration_failed", "DNS resolution failed"))
        assertEquals(R.string.warp_reg_failed, warpStartFailureLabel("registration_failed", null))
    }

    @Test fun unknownMessagesNeverBecomeLabelsOrDependOnUserInput() {
        assertEquals(R.string.err_engine_start, connectionErrorLabel("untrusted detail"))
        assertEquals(R.string.err_port_busy, connectionErrorLabel("bind_failed_98"))
        assertEquals(R.string.warp_storage_failed, connectionErrorLabel("KeyStore save failed"))
        assertEquals(R.string.warp_reg_network, connectionErrorLabel("registration_network_error"))
        assertEquals(R.string.warp_reg_timeout, connectionErrorLabel("WARP registration timeout"))
        assertEquals(R.string.warp_reg_failed, connectionErrorLabel("MASQUE enroll failed"))
    }

    @Test fun nativeErrorsDoNotRetainProviderFields() {
        assertEquals("warp_registration_network", warpFailureCode("network error at node.example"))
        assertEquals("warp_registration_failed", warpFailureCode("provider detail"))
        assertEquals(R.string.warp_storage_read, warpStartFailureLabel("registration_failed", "warp_storage_read"))
    }
}

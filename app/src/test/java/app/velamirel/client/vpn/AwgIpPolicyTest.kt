package app.velamirel.client.vpn

import app.velamirel.client.core.TunWarpConfigPayload
import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AwgIpPolicyTest {
    private val auto = VelaTuningSettings(ipStackMode = "auto")
    private val full = TunWarpConfigPayload(mode = 2, addressV6 = "2606:4700:100::42/128")

    @Test fun onlySuccessfulFullAwgCanEnableAutomaticV6() {
        assertTrue(AwgIpPolicy.canEnable(auto, full, 0))
        assertFalse(AwgIpPolicy.canEnable(auto, full, -1))
        for (mode in listOf(0, 1)) assertFalse(AwgIpPolicy.canEnable(auto, full.copy(mode = mode), 0))
        assertFalse(AwgIpPolicy.canEnable(auto, full.copy(isCloudflareAnycast = false), 0))
        assertFalse(AwgIpPolicy.canEnable(auto.copy(customAwgConfigEnabled = true), full, 0))
    }

    @Test fun noIpv6WithoutAssignedGlobalAddress() {
        for (address in listOf("", "not.a.host", "::", "::1", "fe80::1", "fd00::2", "2606:dead:::beef", "2606::1%1", "127.0.0.1")) {
            assertFalse(address, AwgIpPolicy.canEnable(auto, full.copy(addressV6 = address), 0))
        }
    }

    @Test fun directSiteExclusionsAndV4OnlyOverrideAnOldAutomaticDecision() {
        for (tuning in listOf(
            auto.copy(ipStackMode = "ipv4_only"),
            auto.copy(warpIpv4Only = true),
            auto.copy(customBypassDomains = "example.org"),
            auto.copy(customAwgConfigEnabled = true),
        )) {
            assertFalse(AwgIpPolicy.canEnable(tuning, full, 0))
            assertFalse(AwgIpPolicy.dualStack(tuning, autoAwgActive = true))
        }
        assertFalse(AwgIpPolicy.canEnable(auto, full.copy(customBypassDomains = "example.org"), 0))
    }

    @Test fun explicitDualIsIndependentOfAutomaticSessionAndAutoResetsOnTeardown() {
        assertTrue(AwgIpPolicy.dualStack(auto.copy(ipStackMode = "dual_stack"), autoAwgActive = false))
        assertFalse(AwgIpPolicy.dualStack(auto, autoAwgActive = false))
        assertTrue(AwgIpPolicy.dualStack(auto, autoAwgActive = true))
    }
}

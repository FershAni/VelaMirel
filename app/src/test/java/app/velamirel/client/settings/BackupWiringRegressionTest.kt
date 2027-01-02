package app.velamirel.client.settings

import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.MasqueConfigBuilder
import app.velamirel.client.core.TunnelRoutingMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupWiringRegressionTest {
    private fun legacy(fields: String = "", extra: String = "") = VelaBackupManager.parseBackupJson(
        """{"app":"byebyedpi","settings":{"auto_connect":true$fields}$extra}""",
    )

    @Test
    fun foreignOrMalformedAppTagsCannotClearPackagesThroughLegacyFallback() {
        for (tag in listOf("\"other\"", "false", "{}", "[]")) {
            for (version in listOf("", ""","schemaVersion":0""", ""","schemaVersion":1""")) {
                val parsed = VelaBackupManager.parseBackupJson(
                    """{"app":$tag$version,"settings":{},"apps":[]}""",
                )
                assertFalse("$tag $version", parsed.ok)
                assertEquals("app", parsed.invalidField)
                assertEquals(0, parsed.importedKeys)
            }
        }
    }

    @Test
    fun legacyAppAliasesAndUntaggedBackupsKeepKnownFilterModes() {
        for (tag in listOf("", """"app":"byedpi",""", """"app":"byebyedpi",""", """"app":" ByeByeDPI+ ",""")) {
            for (mode in listOf("disable", "blacklist", "whitelist")) {
                val parsed = VelaBackupManager.parseBackupJson(
                    """{${tag}"settings":{"applist_type":" ${mode.uppercase()} "},"apps":["org.keep"]}""",
                )
                assertTrue("$tag $mode", parsed.ok)
                assertEquals(VelaBackupManager.FORMAT_LEGACY_BYEDPI, parsed.sourceFormat)
                assertEquals(mode, parsed.appListType)
                assertEquals(setOf("org.keep"), parsed.excludedPackages)
            }
        }
        val native = VelaBackupManager.parseBackupJson("""{"schemaVersion":1,"settings":{"autoConnect":true}}""")
        assertTrue(native.ok)
        assertEquals(VelaBackupManager.FORMAT_VELA_MIREL, native.sourceFormat)
    }

    @Test
    fun invalidLegacyFilterModeCannotTurnAWhitelistIntoAnEmptyBlacklist() {
        for (mode in listOf("\"typo\"", "\" \"", "true", "42", "{}", "[]")) {
            val parsed = VelaBackupManager.parseBackupJson(
                """{"app":"byedpi","settings":{"applist_type":$mode},"apps":[]}""",
            )
            assertFalse(mode, parsed.ok)
            assertEquals("applist_type", parsed.invalidField)
            assertEquals(0, parsed.importedKeys)
        }
        val absent = legacy(""","applist_type":null""")
        val current = VelaTuningSettings(appListType = "whitelist", excludedPackages = setOf("org.keep"))
        val restored = VelaBackupManager.planRestore(absent, current, isMobile = false).tuning
        assertTrue(absent.ok)
        assertEquals(current.appListType, restored.appListType)
        assertEquals(current.excludedPackages, restored.excludedPackages)
    }

    @Test
    fun legacyBuiltInsAndMissingListsDoNotEraseLocalRules() {
        val current = VelaTuningSettings(customSplitDomains = "keep.example", excludedPackages = setOf("org.keep"))
        for (root in listOf(
            "",
            ""","domainLists":null,"apps":null""",
            ""","domainLists":[]""",
            ""","domainLists":[{"id":"builtin","isBuiltIn":true}]""",
            ""","domainLists":[{"id":"builtin","isBuiltIn":true,"domains":["builtin.example"]}]""",
            ""","domainLists":[{"id":"custom","domains":null}]""",
        )) {
            val parsed = legacy(""","target_custom_domains":null""", root)
            assertTrue(root, parsed.ok)
            assertNull(parsed.customSplitDomains)
            assertNull(parsed.excludedPackages)
            val plan = VelaBackupManager.planRestore(parsed, current, isMobile = false)
            assertTrue(plan.ready)
            assertEquals(current.customSplitDomains, plan.tuning.customSplitDomains)
            assertEquals(current.excludedPackages, plan.tuning.excludedPackages)
            assertTrue(plan.tuning.autoConnect)
        }
    }

    @Test
    fun invalidLegacySitesOrPackagesRejectTheWholeBackupBeforeWriting() {
        val full = (1..SiteFilterRules.MAX_SITES).joinToString(",") { "site$it.example" }
        val overflow = legacy(
            ""","target_custom_domains":"$full"""",
            ""","domainLists":[{"id":"custom","domains":["extra.example"]}]""",
        )
        assertFalse(overflow.ok)
        for (value in listOf("true", "[]", "\"???\"", "\"ok.example,???\"")) {
            val parsed = legacy(""","target_custom_domains":$value""")
            assertFalse(value, parsed.ok)
        }
        for (root in listOf(
            ""","domainLists":{}""",
            ""","domainLists":[false]""",
            ""","domainLists":[{"id":"custom","domains":"example.org"}]""",
            ""","domainLists":[{"isBuiltIn":"maybe","domains":["example.org"]}]""",
            ""","domainLists":[{"domains":["ok.example","???"]}]""",
            ""","domainLists":[{"domains":[false]}]""",
            ""","domainLists":[{"domains":[" "]}]""",
            ""","apps":{}""",
            ""","apps":[{}]""",
            ""","apps":["bad/pkg"]""",
        )) {
            val parsed = legacy(""","target_custom_domains":"keep.example"""", root)
            assertFalse(root, parsed.ok)
            assertEquals(0, parsed.importedKeys)
        }
    }

    @Test
    fun legacyExplicitClearAndValidMergedSitesArePreserved() {
        val mixed = legacy(extra = ""","apps":["org.keep","bad/pkg"]""")
        assertTrue(mixed.ok)
        assertEquals(setOf("org.keep"), mixed.excludedPackages)
        val clear = legacy(""","target_custom_domains":""""", ""","apps":[]""")
        assertTrue(clear.ok)
        assertEquals("", clear.customSplitDomains)
        assertEquals(emptySet<String>(), clear.excludedPackages)
        assertEquals("", legacy(extra = ""","domainLists":[{"id":"custom","domains":[]}]""").customSplitDomains)
        val valid = legacy(
            ""","target_custom_domains":"EXAMPLE.ORG"""",
            ""","domainLists":[{"id":"custom","isBuiltIn":true,"domains":["example.org","https://other.example/a"]}],"apps":["org.keep"]""",
        )
        assertTrue(valid.ok)
        assertEquals("example.org,other.example", valid.customSplitDomains)
        assertEquals(setOf("org.keep"), valid.excludedPackages)
    }

    @Test
    fun postSaveFailureReportsPartialImportAndRefreshesIndependentServices() {
        val steps = mutableListOf<String>()
        fun run(fail: String): BackupApplyResult {
            steps.clear()
            fun step(name: String) {
                steps += name
                if (name == fail) error("test failure")
            }
            return VelaBackupManager.runRestoreSteps(
                saveTuning = { step("settings"); VelaTuningSettings() },
                savePreset = { step("preset") },
                saveMode = { step("mode") },
                saveAutopilot = { step("autopilot") },
                refreshVpn = { _, modeSaved -> step(if (modeSaved) "vpn" else "fallback") },
                refreshOthers = listOf({ step("dpi") }, { step("telegram") }, { step("tile") }),
                reload = { step("reload") },
            )
        }
        assertEquals(BackupApplyResult.PARTIAL, run("mode"))
        assertEquals(listOf("settings", "preset", "mode", "autopilot", "fallback", "dpi", "telegram", "tile", "reload"), steps)
        assertEquals(BackupApplyResult.PARTIAL, run("preset"))
        assertTrue("mode" in steps)
        assertEquals(BackupApplyResult.LIVE_FAILED, run("dpi"))
        assertTrue("telegram" in steps && "tile" in steps)
        assertEquals(BackupApplyResult.UNVERIFIED, run("settings"))
        assertEquals(listOf("settings", "reload"), steps)
        assertEquals(BackupApplyResult.UNVERIFIED, run("reload"))
        assertEquals(BackupApplyResult.APPLIED, run("none"))
    }

    private fun exported(tuning: VelaTuningSettings) = VelaBackupManager.parseBackupJson(
        VelaBackupManager.encodeBackupJson(
            tuning, TunnelRoutingMode.FULL_WARP_AWG, DpiPreset.AUTO_BALANCED, autopilotEnabled = false,
        ),
    ).also { assertTrue(it.ok) }

    @Test
    fun customAwgSelectionRequiresALocalFileBeforeApplyingAnySettings() {
        val backup = exported(VelaTuningSettings(customAwgConfigEnabled = true))
        val current = VelaTuningSettings()
        val missing = VelaBackupManager.planRestore(backup, current, isMobile = false)
        assertFalse(missing.ready)
        assertTrue(missing.needsAwgFile)
        assertTrue(missing.tuning.customAwgConfigEnabled)
        val local = VelaBackupManager.planRestore(backup, current, isMobile = false, customAwgAvailable = true)
        assertTrue(local.ready)
        assertTrue(local.tuning.customAwgConfigEnabled)
        assertTrue(VelaBackupManager.planRestore(exported(current), current, isMobile = false).ready)
    }

    @Test
    fun legacyImportRequiresChoiceForMatchingSitesAndRejectsAnOutdatedChoice() {
        val backup = VelaBackupManager.parseBackupJson(
            """{"app":"byebyedpi","settings":{"target_custom_domains":"EXAMPLE.ORG,video.example"}}""",
        )
        assertTrue(backup.ok)
        val current = VelaTuningSettings(customBypassDomains = "example.org,local.example")
        val preview = VelaBackupManager.planRestore(backup, current, isMobile = true)
        assertFalse(preview.ready)
        assertEquals(listOf("example.org"), preview.conflictingSites)
        val choice = ConfirmedSiteRoutes(preview.conflictingSites, throughWarp = true)
        val viaWarp = VelaBackupManager.planRestore(backup, current, isMobile = true, confirmed = choice)
        assertTrue(viaWarp.ready)
        assertEquals("example.org,video.example", viaWarp.tuning.customSplitDomains)
        assertEquals("local.example", viaWarp.tuning.customBypassDomains)
        val direct = VelaBackupManager.planRestore(
            backup, current, isMobile = true, confirmed = choice.copy(throughWarp = false),
        )
        assertTrue(direct.ready)
        assertEquals("video.example", direct.tuning.customSplitDomains)
        assertEquals(current.customBypassDomains, direct.tuning.customBypassDomains)
        val changed = current.copy(customBypassDomains = "example.org,video.example")
        val stale = VelaBackupManager.planRestore(backup, changed, isMobile = true, confirmed = choice)
        assertFalse(stale.ready)
        assertEquals(listOf("example.org", "video.example"), stale.conflictingSites)
    }

    @Test
    fun nativeBackupWithDuplicateSitesAlsoRequiresReview() {
        val backup = VelaBackupManager.parseBackupJson(
            """{"app":"velamirel","schemaVersion":1,"settings":{"customSplitDomains":"EXAMPLE.ORG","customBypassDomains":"https://example.org/a"}}""",
        )
        assertTrue(backup.ok)
        val preview = VelaBackupManager.planRestore(backup, VelaTuningSettings(), isMobile = false)
        assertFalse(preview.ready)
        assertEquals(listOf("example.org"), preview.conflictingSites)
    }

    @Test
    fun importedWarpChildCannotDisplaceAnExistingDirectParent() {
        val parsed = VelaBackupManager.parseBackupJson(
            """{"app":"byebyedpi","settings":{"target_custom_domains":"video.Example.org,media.example"}}""",
        )
        val current = VelaTuningSettings(customBypassDomains = "example.org,local.example")
        val preview = VelaBackupManager.planRestore(parsed, current, isMobile = true)
        assertFalse(preview.ready)
        assertEquals(DirectParentRule("example.org", "video.example.org"), preview.blockedBy)
        assertEquals(current.customBypassDomains, preview.tuning.customBypassDomains)
        val edited = current.copy(customBypassDomains = "local.example")
        val retried = VelaBackupManager.planRestore(parsed, edited, isMobile = true)
        assertTrue(retried.ready)
        assertEquals("local.example", retried.tuning.customBypassDomains)
        assertEquals("video.example.org,media.example", retried.tuning.customSplitDomains)
    }

    @Test
    fun resolvingAnExactConflictForWarpCannotBypassParentValidation() {
        val parsed = exported(VelaTuningSettings(
            customSplitDomains = "video.example.org,keep.example",
            customBypassDomains = "example.org,video.example.org,other.example",
        ))
        val current = VelaTuningSettings()
        val initial = VelaBackupManager.planRestore(parsed, current, isMobile = false)
        assertEquals(listOf("video.example.org"), initial.conflictingSites)
        val choice = ConfirmedSiteRoutes(initial.conflictingSites, throughWarp = true)
        val viaWarp = VelaBackupManager.planRestore(parsed, current, isMobile = false, confirmed = choice)
        assertFalse(viaWarp.ready)
        assertEquals(DirectParentRule("example.org", "video.example.org"), viaWarp.blockedBy)
        assertEquals("example.org,other.example", viaWarp.tuning.customBypassDomains)
        val direct = VelaBackupManager.planRestore(
            parsed, current, isMobile = false, confirmed = choice.copy(throughWarp = false),
        )
        assertTrue(direct.ready)
        assertEquals("keep.example", direct.tuning.customSplitDomains)
        assertEquals("example.org,video.example.org,other.example", direct.tuning.customBypassDomains)
    }

    @Test
    fun unrelatedPartialRestoreLeavesExistingRulesInPlace() {
        val current = VelaTuningSettings(
            customSplitDomains = "video.example.org,keep.example", customBypassDomains = "example.org,other.example",
        )
        val parsed = VelaBackupManager.parseBackupJson(
            """{"app":"velamirel","schemaVersion":1,"settings":{"largeFont":true}}""",
        )
        val preview = VelaBackupManager.planRestore(parsed, current, isMobile = false)
        assertTrue(preview.ready)
        assertEquals(current.copy(largeFont = true), preview.tuning)
    }

    @Test
    fun legacySettingsStillRoundTripWithoutEnablingPerNetworkModes() {
        val tuning = VelaTuningSettings(
            networkProfilesEnabled = true, modeSplitByNetwork = false,
            dpiBufferSize = 32768, dpiMaxConnections = 1024, tgAutostop = true, tvRemoteMode = true,
        )
        val previous = VelaTuningSettings(networkProfilesEnabled = false, modeSplitByNetwork = true)
        val restored = VelaBackupManager.planRestore(exported(tuning), previous, isMobile = false)
        assertTrue(restored.ready)
        assertFalse(restored.resolveNetworkAtApply)
        assertFalse(restored.tuning.modeSplitByNetwork)
        assertTrue(restored.tuning.networkProfilesEnabled)
        assertEquals(32768, restored.tuning.dpiBufferSize)
        assertEquals(1024, restored.tuning.dpiMaxConnections)
        assertTrue(restored.tuning.tgAutostop)
        assertTrue(restored.tuning.tvRemoteMode)
    }

    private fun payload(tuning: VelaTuningSettings, smartDns: Boolean = false) =
        MasqueConfigBuilder.resolveDnsUrls(tuning).let { urls ->
            MasqueConfigBuilder.buildStartPayload(
                transport = "http2", ipPolicy = "auto", allowLan = false,
                customEndpointV4 = null, customEndpointV6 = null, sni = null,
                warpOverrideUrl = urls.warpOverrideUrl, providerUrl = urls.providerUrl,
                aiDotSni = "", aiSplitEnabled = smartDns, gameDnsEnabled = smartDns,
                youtubeEuDoh = tuning.youtubeEuDoh, customSmartDomains = emptyList(),
            )
        }

    @Test
    fun importedWarpDnsPresetIsInactiveWhilePrimaryDohIsOffAndExplicitProviderWins() {
        val backup = VelaBackupManager.parseBackupJson(
            """{"app":"byebyedpi","settings":{"warp_dns_preset":"google","doh_enabled":false,"doh_provider":"smart_auto"}}""",
        )
        assertTrue(backup.ok)
        val restored = VelaBackupManager.planRestore(backup, VelaTuningSettings(), isMobile = false).tuning
        assertEquals("google", restored.warpDnsPreset)
        assertEquals("auto", restored.dnsProvider)
        assertFalse(restored.dohEnabled)
        assertEquals(MasqueConfigBuilder.DnsUrls(), MasqueConfigBuilder.resolveDnsUrls(restored))
        assertEquals("standard", payload(restored).dnsMode)
        assertNull(payload(restored).customDnsEndpoint)
        assertEquals("selective", payload(restored, smartDns = true).dnsMode)
        val enabled = restored.copy(dohEnabled = true)
        assertEquals("https://dns.google/dns-query", payload(enabled).customDnsEndpoint)
        assertEquals("https://dns.quad9.net/dns-query", payload(enabled.copy(dnsProvider = "quad9")).customDnsEndpoint)
        val custom = enabled.copy(dnsProvider = "custom", customDohUrl = "https://resolver.example/dns-query")
        assertEquals(custom.customDohUrl, payload(custom).customDnsEndpoint)
        assertNull(payload(custom.copy(customDohUrl = "")).customDnsEndpoint)
        assertNull(payload(custom.copy(dohEnabled = false)).customDnsEndpoint)
    }

    @Test
    fun youtubeLocalDnsDoesNotMutateMasqueConfigAcrossDnsModes() {
        for (primary in listOf(false, true)) for (smart in listOf(false, true)) {
            val tuning = VelaTuningSettings(dohEnabled = primary, dnsProvider = "google", youtubeEuDoh = false)
            assertEquals(
                MasqueConfigBuilder.buildConfigJson(payload(tuning, smart)),
                MasqueConfigBuilder.buildConfigJson(payload(tuning.copy(youtubeEuDoh = true), smart)),
            )
        }
    }
}

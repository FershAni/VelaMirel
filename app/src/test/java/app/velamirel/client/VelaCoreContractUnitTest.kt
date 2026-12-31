package app.velamirel.client

import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.MasqueConfigBuilder
import app.velamirel.client.core.MasqueDomainRule
import app.velamirel.client.core.MasqueStartConfigPayload
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaBackupManager
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.TvFocusHelper
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.vpn.PhysicalNetworkSnapshot
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.VelaWarpController
import app.velamirel.client.warp.WarpCredentialStore
import javax.crypto.KeyGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VelaCoreContractUnitTest {

    @Test
    fun virtualTunDnsContractEnforcesSmartDnsProtection() {
        assertTrue(MasqueConfigBuilder.shouldUseVirtualTunDns("selective"))
        assertTrue(MasqueConfigBuilder.shouldUseVirtualTunDns("full_custom"))
        assertFalse(MasqueConfigBuilder.shouldUseVirtualTunDns("standard"))
        assertFalse(MasqueConfigBuilder.shouldUseVirtualTunDns("1.1.1.1"))
        assertFalse(MasqueConfigBuilder.shouldUseVirtualTunDns("Cloudflare"))

        assertEquals(
            "192.0.2.3" to "2001:db8:1111::3",
            MasqueConfigBuilder.resolveTunDnsPair("selective"),
        )
        assertEquals(
            "1.1.1.1" to "2606:4700:4700::1111",
            MasqueConfigBuilder.resolveTunDnsPair("standard"),
        )
    }

    @Test
    fun masqueStartConfigClampsMtuAndEnforcesLibmasqueSchema() {
        val selectivePayload = MasqueConfigBuilder.buildStartPayload(
            transport = "auto",
            ipPolicy = "auto",
            allowLan = false,
            customEndpointV4 = null,
            customEndpointV6 = null,
            sni = null,
            warpOverrideUrl = null,
            providerUrl = null,
            aiDotSni = "dns.malw.link",
            aiSplitEnabled = true,
            gameDnsEnabled = true,
            youtubeEuDoh = true,
            customSmartDomains = listOf("discord.gg"),
            mtu = 512,
        )
        val selectiveJson = MasqueConfigBuilder.buildConfigJson(selectivePayload)
        assertTrue(selectiveJson.contains("\"mtu\":1280"))
        assertTrue(selectiveJson.contains("\"dnsMode\":\"selective\""))
        assertTrue(selectiveJson.contains("\"dnsPreset\":\"custom\""))
        assertTrue(selectiveJson.contains("\"customDnsEndpoint\":\"https://d.webshiftvpn.ru/dns-query\""))
        assertTrue(selectiveJson.contains("\"gamesDnsPreset\":\"game_auto\""))
        assertTrue(selectiveJson.contains("\"ai\""))
        assertTrue(selectiveJson.contains("\"games\""))
        assertFalse(selectiveJson.contains("\"work_dev\""))
        assertFalse(selectiveJson.contains("\"social\""))
        assertFalse(selectiveJson.contains("\"music\""))
        assertTrue(selectiveJson.contains("\"geller-pa.googleapis.com\""))
        assertTrue(selectiveJson.contains("\"chatgpt.com\""))
        assertTrue(selectiveJson.contains("\"claude.ai\""))
        assertTrue(selectiveJson.contains("\"grok.com\""))
        assertTrue(selectiveJson.contains("\"target\":\"nullsproxy\""))
        assertFalse("Legacy dns.malw.link must auto-upgrade away from dead malw preset", selectiveJson.contains("malw"))
        assertFalse("Must never emit unsupported dnsMode=smart_ai", selectiveJson.contains("smart_ai"))
        assertFalse("Must never emit unsupported target=auto", selectiveJson.contains("\"target\":\"auto\""))

        val aiOnlySelective = MasqueConfigBuilder.buildStartPayload(
            transport = "auto",
            ipPolicy = "auto",
            allowLan = false,
            customEndpointV4 = null,
            customEndpointV6 = null,
            sni = null,
            warpOverrideUrl = null,
            providerUrl = null,
            aiDotSni = "dns.malw.link",
            aiSplitEnabled = true,
            gameDnsEnabled = false,
            youtubeEuDoh = true,
            customSmartDomains = emptyList(),
        )
        assertEquals(null, aiOnlySelective.gamesDnsPreset)
        assertEquals(listOf("ai"), aiOnlySelective.enabledDnsCategories)
        assertEquals("https://dns.malw.link/dns-query", MasqueConfigBuilder.resolveMasqueDnsUrl("malw"))

        val customPayload = MasqueConfigBuilder.buildStartPayload(
            transport = "http2",
            ipPolicy = "ipv4_only",
            allowLan = true,
            customEndpointV4 = "162.159.198.1",
            customEndpointV6 = null,
            sni = null,
            warpOverrideUrl = "https://dns.comss.one/dns-query",
            providerUrl = null,
            aiDotSni = "dns.malw.link",
            aiSplitEnabled = true,
            gameDnsEnabled = true,
            youtubeEuDoh = false,
            customSmartDomains = emptyList(),
        )
        val customJson = MasqueConfigBuilder.buildConfigJson(customPayload)
        assertTrue(customJson.contains("\"dnsMode\":\"full_custom\""))
        assertTrue(customJson.contains("\"customDnsEndpoint\":\"https://dns.comss.one/dns-query\""))
        assertTrue(customJson.contains("\"target\":\"nullsproxy\""))

        val standardPayload = MasqueConfigBuilder.buildStartPayload(
            transport = "auto",
            ipPolicy = "auto",
            allowLan = false,
            customEndpointV4 = null,
            customEndpointV6 = null,
            sni = null,
            warpOverrideUrl = null,
            providerUrl = null,
            aiDotSni = "dns.malw.link",
            aiSplitEnabled = false,
            gameDnsEnabled = false,
            youtubeEuDoh = false,
            customSmartDomains = emptyList(),
        )
        val standardJson = MasqueConfigBuilder.buildConfigJson(standardPayload)
        assertTrue(standardJson.contains("\"dnsMode\":\"standard\""))
        assertFalse(standardJson.contains("domainRules"))
    }

    @Test
    fun listenPortsUnpackCleanlyFrom64BitWord() {
        val packed = (1443L shl 32) or (10805L and 0xFFFF_FFFFL)
        val ports = VelaNative.unpackListenPorts(packed)
        assertEquals(1443, ports.mtprotoPort)
        assertEquals(10805, ports.socks5Port)
    }

    @Test
    fun tvPowerFocusRingAlwaysMaintainsContrastAgainstFillAndSurface() {
        val darkSurface = (0xFF shl 24) or (0x0E shl 16) or (0x13 shl 8) or 0x1A
        val cyanPrimary = (0xFF shl 24) or (0x5C shl 16) or (0xE1 shl 8) or 0xE6
        val idleStroke = (0xFF shl 24) or (0x2B shl 16) or (0x3A shl 8) or 0x4E
        val ratio = TvFocusHelper.contrastRatio(cyanPrimary, darkSurface)
        assertTrue("Expected high contrast ratio > 7.0, got $ratio", ratio > 7.0)

        val focusedStyle = TvFocusHelper.resolvePowerFocusStyle(
            focused = true,
            buttonFillColor = cyanPrimary,
            surfaceColor = darkSurface,
            idleStrokeColor = idleStroke,
        )
        assertEquals(4, focusedStyle.strokeWidthDp)
        assertTrue(focusedStyle.scale > 1.0f)

        val unfocusedStyle = TvFocusHelper.resolvePowerFocusStyle(
            focused = false,
            buttonFillColor = cyanPrimary,
            surfaceColor = darkSurface,
            idleStrokeColor = idleStroke,
        )
        assertEquals(idleStroke, unfocusedStyle.strokeColor)
        assertEquals(2, unfocusedStyle.strokeWidthDp)
    }

    @Test
    fun dpiPresetCycleAndTelemetryParserHandleValidAndNullJsonSafely() {
        assertEquals(DpiPreset.MOBILE_LTE, DpiPreset.AUTO_BALANCED.next())
        assertEquals(DpiPreset.AUTO_BALANCED, DpiPreset.AGGRESSIVE_16KB.next())
        assertEquals(DpiPreset.HOME_ISP, DpiPreset.fromKey("home_isp"))
        assertEquals(DpiPreset.AUTO_BALANCED, DpiPreset.fromKey("unknown"))

        val valid = """{"running":true,"listenPort":1080,"preset":"mobile_lte","handshakeOk":14,"zeroEof":2,"throttled16kb":1,"rxBytes":65536}"""
        val snap = VelaNative.parseDpiTelemetryJson(valid)
        assertNotNull(snap)
        assertTrue(snap!!.running)
        assertEquals(1080, snap.listenPort)
        assertEquals("mobile_lte", snap.preset)
        assertEquals(14L, snap.handshakeOk)
        assertEquals(2L, snap.zeroEof)
        assertEquals(1L, snap.throttled16kb)

        // Null-field resilience under Gson reflection
        val nullPreset = VelaNative.parseDpiTelemetryJson("""{"running":false,"preset":null}""")
        assertNotNull(nullPreset)
        assertEquals("auto_balanced", nullPreset!!.preset)
        assertNull(VelaNative.parseDpiTelemetryJson("not-json"))
    }

    @Test
    fun tunTelemetryParserHandlesCombinedDnsDpiAndTelegramCounters() {
        val json = """
            {
              "running": true,
              "preset": "aggressive_16kb",
              "activeTcpFlows": 3,
              "dpiFlows": 18,
              "telegramFlows": 7,
              "droppedQuic": 12,
              "tunRxPkts": 420,
              "tunTxPkts": 395,
              "dnsQueries": 25,
              "dnsCacheHits": 11,
              "dnsFastSynth": 9,
              "dnsAiSplit": 2,
              "dnsRttMs": 34,
              "dpiHandshakeOk": 17,
              "dpiZeroEof": 1,
              "dpiThrottled16kb": 0,
              "rxBytes": 1048576,
              "txBytes": 65536
            }
        """.trimIndent()
        val snap = VelaNative.parseTunTelemetryJson(json)
        assertNotNull(snap)
        assertTrue(snap!!.running)
        assertEquals("aggressive_16kb", snap.preset)
        assertEquals(18L, snap.dpiFlows)
        assertEquals(7L, snap.telegramFlows)
        assertEquals(12L, snap.droppedQuic)
        assertEquals(25L, snap.dnsQueries)
        assertEquals(9L, snap.dnsFastSynth)
        assertEquals(2L, snap.dnsAiSplit)
        assertEquals(17L, snap.dpiHandshakeOk)

        val nullPreset = VelaNative.parseTunTelemetryJson("""{"running":true,"preset":null}""")
        assertNotNull(nullPreset)
        assertEquals("auto_balanced", nullPreset!!.preset)
        assertNull(VelaNative.parseTunTelemetryJson(""))
        assertNull(VelaNative.parseTunTelemetryJson("{broken"))
    }

    @Test
    fun warpRoutingModeEnvelopeParsersAndAesGcmStoreContractHold() {
        assertEquals(TunnelRoutingMode.HYBRID_WARP_SPLIT, TunnelRoutingMode.DPI_ONLY.next())
        assertEquals(TunnelRoutingMode.DPI_ONLY, TunnelRoutingMode.FULL_WARP_MASQUE.next())
        assertFalse(TunnelRoutingMode.DPI_ONLY.requiresWarpCredentials())
        assertTrue(TunnelRoutingMode.FULL_WARP_AWG.requiresWarpCredentials())
        assertEquals(TunnelRoutingMode.HYBRID_WARP_SPLIT, TunnelRoutingMode.fromKey("unknown"))

        val awgJson = """
            {
              "ok": true,
              "privateKey": "PRIV_KEY_B64=",
              "publicKey": "PUB_KEY_B64=",
              "peerPublicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
              "clientId": "bH0B",
              "reserved": [108, 125, 1],
              "addressV4": "172.16.0.2",
              "addressV6": "2606:4700:110::2",
              "regId": "reg-1",
              "token": "tok-1",
              "accountType": "free"
            }
        """.trimIndent()
        val parsedAwg = VelaNative.parseAwgEnrollmentJson(awgJson)
        assertNotNull(parsedAwg)
        assertTrue(parsedAwg!!.ok)
        assertEquals("bH0B", parsedAwg.clientId)

        val warpCfgJson = VelaNative.buildTunWarpJson(
            VelaWarpController.buildTunWarpPayload(
                mode = TunnelRoutingMode.FULL_WARP_AWG,
                identity = parsedAwg,
                networkKey = "cell_42",
                screenOn = true,
            )
        )
        assertTrue(warpCfgJson.contains("\"mode\":2"))
        assertTrue(warpCfgJson.contains("\"clientId\":\"bH0B\""))
        assertTrue(warpCfgJson.contains("\"networkKey\":\"cell_42\""))
        assertFalse("Base64 '=' padding must never be HTML-escaped as \\u003d", warpCfgJson.contains("\\u003d"))
        assertTrue(warpCfgJson.contains("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="))

        val masqueSnap = VelaNative.parseMasqueStatusJson(
            """{"phase":"connected","transport":"http3","dnsLatencyMs":29,"smartDnsQueries":14}"""
        )
        assertNotNull(masqueSnap)
        assertEquals("connected", masqueSnap!!.phase)
        assertEquals("http3", masqueSnap.transport)
        assertEquals(29L, masqueSnap.dnsLatencyMs)

        // AES-256-GCM encryption/decryption contract test
        val keyGen = KeyGenerator.getInstance("AES").apply { init(256) }
        val secretKey = keyGen.generateKey()
        val iv = WarpCredentialStore.generateSoftwareTestIv()
        val sealed = WarpCredentialStore.encryptBytesWithKey(secretKey, awgJson.toByteArray(Charsets.UTF_8), iv)
        val restored = String(WarpCredentialStore.decryptBytesWithKey(secretKey, sealed), Charsets.UTF_8)
        assertEquals(awgJson, restored)
    }

    @Test
    fun autopilotStatusSnapshotParserHandlesValidAndInvalidJsonSafely() {
        val dns = VelaNative.parseAutopilotStatusJson("""{"state":"inconclusive","diagnosis":"dns_failed"}""")!!
        assertEquals("dns_failed", dns.diagnosis)
        assertEquals("inconclusive", dns.state)
        assertFalse(dns.recommendWarp)
        assertFalse(dns.videoTcpSeen)
        val live = VelaNative.parseAutopilotStatusJson("""{"state":"active","videoTcpSeen":true}""")!!
        assertTrue(live.videoTcpSeen)
        assertNull(VelaNative.parseAutopilotStatusJson(null))
        assertNull(VelaNative.parseAutopilotStatusJson("   "))

        val json = """{"state":"warp_recommended","diagnosis":"tspu_throttled_16kb","activeLabel":"anti16kb_window_sack_multisplit","activePresetCode":3,"scoreBps":1240000,"handshakeMs":118,"probeRxBytes":14336,"recommendWarp":true,"fromCache":false,"mutationsCount":2,"elapsedMs":1840,"cachedTriplets":3,"networkKey":"lte_mts","ispAsn":"mccmnc_25001"}"""
        val parsed = VelaNative.parseAutopilotStatusJson(json)
        assertNotNull(parsed)
        assertEquals("warp_recommended", parsed!!.state)
        assertEquals("tspu_throttled_16kb", parsed.diagnosis)
        assertEquals("anti16kb_window_sack_multisplit", parsed.activeLabel)
        assertEquals(3, parsed.activePresetCode)
        assertEquals(118, parsed.handshakeMs)
        assertEquals(14336L, parsed.probeRxBytes)
        assertTrue(parsed.recommendWarp)
        assertFalse(parsed.fromCache)
        assertEquals(2, parsed.mutationsCount)
        assertEquals(3, parsed.cachedTriplets)
    }

    @Test
    fun legacyByeByeDpiJsonBackupMigratesCleanlyToVelaMirel() {
        val legacyJson = """
            {
              "app": "byedpi",
              "version": "0.2.0-pre-release7",
              "apps": ["ru.sberbankmobile", "../../invalid/pkg", "org.telegram.messenger"],
              "domainLists": [
                { "id": "custom", "isBuiltIn": false, "domains": ["*.rutracker.org", "https://chatgpt.com/chat"] }
              ],
              "settings": {
                "applist_type": "blacklist",
                "warp_routing_mode": "full_warp",
                "warp_masque_rust_enabled": true,
                "dpi_autopilot_enabled": false,
                "target_custom_domains": "discord.gg",
                "warp_manual_endpoint_custom": "162.159.198.1:443",
                "doh_ai_split": true,
                "doh_ai_custom_dns": "https://dns.malw.link/dns-query",
                "byedpi_cmd_args": "--wssize 1:6 --drop-sack",
                "appearance_amoled": true,
                "tg_ws_cf_domain": "kws2.pclead.co.uk",
                "tg_ws_disable_secure": true
              }
            }
        """.trimIndent()

        val parsed = VelaBackupManager.parseBackupJson(legacyJson)
        assertTrue(parsed.ok)
        assertEquals(VelaBackupManager.FORMAT_LEGACY_BYEDPI, parsed.sourceFormat)
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, parsed.routingMode)
        assertEquals(DpiPreset.AGGRESSIVE_16KB, parsed.dpiPreset)
        assertEquals(false, parsed.autopilotEnabled)
        assertEquals(SurfaceTheme.AMOLED, parsed.surfaceTheme)
        assertEquals("dns.malw.link", parsed.aiDotSni)
        assertEquals("162.159.198.1:443", parsed.customWarpEndpoint)
        assertEquals("kws2.pclead.co.uk", parsed.tgCfDomain)
        assertEquals(true, parsed.tgHttp80Enabled)
        assertTrue(parsed.customSplitDomains!!.contains("discord.gg"))
        assertTrue(parsed.customSplitDomains.contains("rutracker.org"))
        assertTrue(parsed.customSplitDomains.contains("chatgpt.com"))
        assertEquals(setOf("ru.sberbankmobile", "org.telegram.messenger"), parsed.excludedPackages)
    }

    @Test
    fun nativeVelaMirelBackupRoundTripsAndRejectsCorruptJson() {
        val rejected = VelaBackupManager.parseBackupJson("{not_valid_json")
        assertFalse(rejected.ok)

        val nativeBackup = """
            {
              "app": "velamirel",
              "schemaVersion": 1,
              "version": "1.0.0-alpha1",
              "settings": {
                "routingMode": "hybrid_split",
                "dpiPreset": "home_isp",
                "autopilotEnabled": true,
                "surfaceTheme": "daylight",
                "accentPreset": "warp_amber",
                "animationsEnabled": false,
                "dropQuicOn443": false,
                "aiSplitEnabled": true,
                "aiDotSni": "dns.malw.link",
                "youtubeEuDoh": true,
                "dnsProvider": "adguard",
                "customDohUrl": "https://dns.adguard-dns.com/dns-query",
                "gameDnsEnabled": false,
                "masqueTransport": "http2",
                "masqueSni": "cf.example.org",
                "warpIpv4Only": true,
                "customSplitDomains": "discord.gg, youtube.com",
                "customWarpEndpoint": "188.114.96.3:2408",
                "tgCfDomain": "kws2.fixtelega.co.uk",
                "tgHttp80Enabled": false,
                "excludedApps": ["ru.sberbankmobile"]
              }
            }
        """.trimIndent()
        val parsed = VelaBackupManager.parseBackupJson(nativeBackup)
        assertTrue(parsed.ok)
        assertEquals(VelaBackupManager.FORMAT_VELA_MIREL, parsed.sourceFormat)
        assertEquals(TunnelRoutingMode.HYBRID_WARP_SPLIT, parsed.routingMode)
        assertEquals(DpiPreset.HOME_ISP, parsed.dpiPreset)
        assertEquals(SurfaceTheme.DAYLIGHT, parsed.surfaceTheme)
        assertEquals(VelaAccentPreset.WARP_AMBER, parsed.accentPreset)
        assertEquals(false, parsed.animationsEnabled)
        assertEquals(false, parsed.dropQuicOn443)
        assertEquals("adguard", parsed.dnsProvider)
        assertEquals("https://dns.adguard-dns.com/dns-query", parsed.customDohUrl)
        assertEquals(false, parsed.gameDnsEnabled)
        assertEquals("http2", parsed.masqueTransport)
        assertEquals("cf.example.org", parsed.masqueSni)
        assertEquals(true, parsed.warpIpv4Only)
        assertEquals("188.114.96.3:2408", parsed.customWarpEndpoint)
        assertEquals(false, parsed.tgHttp80Enabled)
    }

    @Test
    fun masqueHelpersExtractAddressesAndSanitizeEndpointsAndDns() {
        assertEquals(
            "172.16.0.2" to null,
            MasqueConfigBuilder.extractMasqueTunAddresses(""),
        )
        assertEquals(
            "172.16.0.7" to "2606:4700:110::2",
            MasqueConfigBuilder.extractMasqueTunAddresses(
                """{"ok":true,"ipv4":"172.16.0.7/32","ipv6":"2606:4700:110::2/128"}"""
            ),
        )
        assertEquals(
            "172.16.0.9" to "fd01::9",
            MasqueConfigBuilder.extractMasqueTunAddresses(
                """{"interface":{"addresses":{"v4":"172.16.0.9/32","v6":"fd01::9/128"}}}"""
            ),
        )

        assertEquals("162.159.198.1" to null, MasqueConfigBuilder.sanitizeMasqueEndpoints("162.159.198.1"))
        assertEquals("162.159.198.1" to null, MasqueConfigBuilder.sanitizeMasqueEndpoints("162.159.198.1:443"))
        assertEquals(null to "2606:4700::1", MasqueConfigBuilder.sanitizeMasqueEndpoints("[2606:4700::1]:443"))
        assertEquals(null to null, MasqueConfigBuilder.sanitizeMasqueEndpoints("188.114.96.3:2408"))
        assertEquals(null to null, MasqueConfigBuilder.sanitizeMasqueEndpoints("162.159.192.1:500"))
        assertEquals(null to null, MasqueConfigBuilder.sanitizeMasqueEndpoints("162.159.193.2:4500"))

        assertEquals("https://dns.adguard-dns.com/dns-query", MasqueConfigBuilder.resolveMasqueDnsUrl("adguard"))
        assertEquals("https://dns.yandex.net/dns-query", MasqueConfigBuilder.resolveMasqueDnsUrl("yandex"))
        assertEquals("https://dns.comss.one/dns-query", MasqueConfigBuilder.resolveMasqueDnsUrl("comss"))
        assertEquals("https://cloudflare-dns.com/dns-query", MasqueConfigBuilder.resolveMasqueDnsUrl("cloudflare"))
        assertEquals("https://dns.quad9.net/dns-query", MasqueConfigBuilder.resolveMasqueDnsUrl("quad9"))
        assertEquals("https://dns.google/dns-query", MasqueConfigBuilder.resolveMasqueDnsUrl("google"))
        assertNull(MasqueConfigBuilder.resolveMasqueDnsUrl("auto"))

        assertEquals("https://dns.malw.link/dns-query", MasqueConfigBuilder.resolveWarpDnsOverrideUrl("malw"))
        assertEquals("https://dns.comss.one/dns-query", MasqueConfigBuilder.resolveWarpDnsOverrideUrl("comss"))
        assertNull(MasqueConfigBuilder.resolveWarpDnsOverrideUrl("auto"))

        val rules = MasqueConfigBuilder.buildDomainRules(
            aiSplitEnabled = true,
            gameDnsEnabled = true,
            youtubeEuDoh = true,
            isFullCustom = true,
            aiTarget = "malw",
        )
        assertTrue(rules.any { it.domain == "brawlstars.com" && it.target == "nullsproxy" })
        assertTrue(rules.any { it.domain == "geller-pa.googleapis.com" && it.target == "malw" })
        assertFalse(rules.any { it.target == "auto" })
    }

    @Test
    fun nativeLogRingBufferTimestampsAndClearsCleanly() {
        VelaNative.clearLogs()
        VelaNative.appendHostLog("test", "hello log line")
        VelaNative.onNativeLog(2, "native error test".toByteArray(Charsets.UTF_8))
        val snap = VelaNative.snapshotLogs()
        assertTrue(snap.size >= 2)
        assertTrue(snap.any { it.contains("[APP/test] hello log line") && it.startsWith("[") })
        assertTrue(snap.any { it.contains("[ERR] native error test") })
        VelaNative.clearLogs()
        assertTrue(VelaNative.snapshotLogs().isEmpty())
    }

    @Test
    fun parseMasqueStatusJsonHandlesNullableFieldsAndStringErrorCodes() {
        val withNulls = """
            {
              "phase": "connected",
              "transport": null,
              "endpointFamily": null,
              "ipv4Available": true,
              "ipv6Available": false,
              "txBytes": 1280,
              "rxBytes": 4096,
              "reconnectCount": 1,
              "activeDnsProvider": null,
              "dnsLatencyMs": null,
              "activeGameDnsProvider": null,
              "gameDnsLatencyMs": null,
              "smartDnsQueries": 5,
              "errorCode": null,
              "errorMessage": null
            }
        """.trimIndent()
        val parsedNulls = VelaNative.parseMasqueStatusJson(withNulls)
        assertNotNull(parsedNulls)
        assertEquals("connected", parsedNulls!!.phase)
        assertEquals("auto", parsedNulls.transport)
        assertEquals("", parsedNulls.errorCode)
        assertEquals(0L, parsedNulls.dnsLatencyMs)
        assertEquals(1280L, parsedNulls.txBytes)

        val withStrErr = """
            {"phase":"error","transport":"http3","errorCode":"HANDSHAKE_TIMEOUT","errorMessage":"timed out"}
        """.trimIndent()
        val parsedErr = VelaNative.parseMasqueStatusJson(withStrErr)
        assertNotNull(parsedErr)
        assertEquals("error", parsedErr!!.phase)
        assertEquals("http3", parsedErr.transport)
        assertEquals("HANDSHAKE_TIMEOUT", parsedErr.errorCode)
        assertEquals("timed out", parsedErr.errorMessage)
    }

    @Test
    fun legacy020Pre7BackupImportsAllSevenSections() {
        val pre7Json = """
            {
              "version": "0.2.0-pre-release7",
              "settings": {
                "engine_operating_mode": "warp_only",
                "ui_expert_mode": true,
                "ui_large_font": true,
                "byedpi_mode": "proxy",
                "game_freedom_enabled": true,
                "lan_proxy_enabled": true,
                "byedpi_proxy_ip": "127.0.0.2",
                "byedpi_proxy_port": "1088",
                "ip_stack_mode": "ipv4_only",
                "network_profiles_enabled": false,
                "host_autolearn_enabled": false,
                "autopilot_warp_fallback": false,
                "target_warp_split_enabled": true,
                "warp_manual_engine": "masque_h2",
                "warp_awg_junk_preset": "jc6_50_220",
                "warp_awg_i1_preset": "v3_dynamic_quic",
                "warp_dns_preset": "comss",
                "telegram_smart_routing": false,
                "tg_ws_cf_enabled": false,
                "tg_ws_autostart": true,
                "tg_ws_autostop": true,
                "tg_ws_pool_size": "8",
                "tg_ws_buffer_kb": "512",
                "telegram_tls_split": false,
                "tg_ws_verbose": true,
                "doh_enabled": true,
                "doh_provider": "adguard",
                "doh_custom_url": "https://dns.example.org/dns-query",
                "dns_ip": "8.8.8.8",
                "bypass_ru_apps": false,
                "applist_type": "whitelist",
                "tv_remote_mode": true,
                "language": "en",
                "auto_connect": true,
                "autostart": true
              },
              "apps": ["com.android.chrome"]
            }
        """.trimIndent()
        val parsed = VelaBackupManager.parseBackupJson(pre7Json)
        assertTrue(parsed.ok)
        assertEquals(VelaBackupManager.FORMAT_LEGACY_BYEDPI, parsed.sourceFormat)
        assertEquals("warp_only", parsed.engineOperatingMode)
        assertEquals(true, parsed.expertMode)
        assertEquals(true, parsed.largeFont)
        assertEquals("proxy", parsed.vpnMode)
        assertEquals(true, parsed.gameDnsEnabled)
        assertEquals(true, parsed.lanProxyEnabled)
        assertEquals("127.0.0.2", parsed.proxyIp)
        assertEquals(1088, parsed.proxyPort)
        assertEquals("ipv4_only", parsed.ipStackMode)
        assertEquals(true, parsed.warpIpv4Only)
        assertEquals("http2", parsed.masqueTransport)
        assertEquals("jc6_50_220", parsed.awgJunkPreset)
        assertEquals("v3_dynamic_quic", parsed.awgI1Preset)
        assertEquals("comss", parsed.warpDnsPreset)
        assertEquals(false, parsed.telegramSmartRouting)
        assertEquals(8, parsed.tgPoolSize)
        assertEquals(512, parsed.tgBufferKb)
        assertEquals("adguard", parsed.dnsProvider)
        assertEquals("8.8.8.8", parsed.dnsFallbackIp)
        assertEquals(false, parsed.bypassRuApps)
        assertEquals("whitelist", parsed.appListType)
        assertEquals(setOf("com.android.chrome"), parsed.excludedPackages)
    }

    @Test
    fun tvFocusRingMaintainsHighContrastAcrossAllSurfaceThemes() {
        assertEquals(SurfaceTheme.OCEAN, SurfaceTheme.fromKey(null))
        assertEquals(SurfaceTheme.OCEAN, VelaSettingsStore.migrateLegacyDefaultTheme(null, false))
        assertEquals(SurfaceTheme.OCEAN, VelaSettingsStore.migrateLegacyDefaultTheme("amoled", false))
        assertEquals(SurfaceTheme.AMOLED, VelaSettingsStore.migrateLegacyDefaultTheme("amoled", true))
        assertEquals(SurfaceTheme.DAYLIGHT, VelaSettingsStore.migrateLegacyDefaultTheme("daylight", false))
        assertEquals(VelaAccentPreset.CYAN_PRISM, VelaAccentPreset.fromKey("unknown"))

        for (theme in SurfaceTheme.entries) {
            for (accent in VelaAccentPreset.entries) {
                val style = TvFocusHelper.resolvePowerFocusStyle(
                    focused = true,
                    buttonFillColor = theme.bgArgb,
                    surfaceColor = theme.bgArgb,
                    idleStrokeColor = accent.primaryArgb,
                )
                assertTrue(
                    "Power ring contrast too low on ${theme.key}/${accent.key}",
                    TvFocusHelper.contrastRatio(style.strokeColor, theme.bgArgb) >= 4.5,
                )
            }
            val (cardRing, widthDp) = TvFocusHelper.resolveCardFocusStroke(
                focused = true,
                surfaceColor = theme.surfaceArgb,
                idleStrokeColor = theme.strokeArgb,
            )
            assertEquals(3, widthDp)
            assertTrue(
                "Card ring contrast too low on ${theme.key}",
                TvFocusHelper.contrastRatio(cardRing, theme.surfaceArgb) >= 4.5,
            )
        }
    }

    @Test
    fun packV10PreservesCustomDomainsAiSplitAndValidNumericWarpPresets() {
        // 1. Non-malw warpOverrideUrl retains AI Smart-DNS split AND customSmartDomains
        val overridePayload = MasqueConfigBuilder.buildStartPayload(
            transport = "auto",
            ipPolicy = "auto",
            allowLan = false,
            customEndpointV4 = null,
            customEndpointV6 = null,
            sni = null,
            warpOverrideUrl = "https://dns.adguard-dns.com/dns-query",
            providerUrl = null,
            aiDotSni = "dns.malw.link",
            aiSplitEnabled = true,
            gameDnsEnabled = true,
            youtubeEuDoh = true,
            customSmartDomains = listOf("4pda.to", "claude.ai"),
        )
        val json = MasqueConfigBuilder.buildConfigJson(overridePayload)
        assertTrue(json.contains("\"dnsMode\":\"full_custom\""))
        assertTrue(json.contains("\"4pda.to\""))
        assertTrue(json.contains("\"geller-pa.googleapis.com\""))
        assertTrue(json.contains("\"target\":\"nullsproxy\""))

        // 2. WARP endpoint presets must contain numeric Anycast IP:ports (never engage.cloudflareclient.com or :2408/:8443)
        val presets = app.velamirel.client.settings.VelaSettingsStore.WARP_ENDPOINT_PRESET_KEYS
        assertTrue(presets.contains("162.159.192.2:1014"))
        assertFalse(presets.any { it.contains("engage.cloudflareclient.com") || it.endsWith(":2408") || it.endsWith(":8443") })

        // 3. TunWarpConfigPayload serializes screenStateOnly & disableI1Decoy cleanly
        val screenPayload = VelaNative.buildTunWarpJson(
            app.velamirel.client.core.TunWarpConfigPayload(
                screenStateOnly = true,
                screenOn = false,
                disableI1Decoy = true,
            )
        )
        assertTrue(screenPayload.contains("\"screenStateOnly\":true"))
        assertTrue(screenPayload.contains("\"disableI1Decoy\":true"))

        // 4. ipv4Only=true strips addressV6 from TunWarpConfigPayload
        val awgId = app.velamirel.client.core.AwgEnrollmentResult(
            ok = true,
            privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            peerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            clientId = "bH0B",
            addressV4 = "172.16.0.2",
            addressV6 = "2606:4700:110:8::2",
        )
        val v4OnlyTun = VelaWarpController.buildTunWarpPayload(
            mode = TunnelRoutingMode.FULL_WARP_AWG,
            identity = awgId,
            networkKey = "wifi_v4only",
            screenOn = true,
            ipv4Only = true,
        )
        assertEquals("", v4OnlyTun.addressV6)
    }

    @Test
    fun packV11SerializesAwgJunkPresetsAndDpiUserOverrides() {
        val dummyIdentity = app.velamirel.client.core.AwgEnrollmentResult(
            ok = true,
            privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            peerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            clientId = "bH0B",
        )
        val junkJson = VelaNative.buildTunWarpJson(
            VelaWarpController.buildTunWarpPayload(
                mode = TunnelRoutingMode.HYBRID_WARP_SPLIT,
                identity = dummyIdentity,
                networkKey = "wifi_test",
                screenOn = true,
                awgJunkPreset = "jc6_50_220",
            )
        )
        assertTrue(junkJson.contains("\"jc\":6"))
        assertTrue(junkJson.contains("\"jmin\":50"))
        assertTrue(junkJson.contains("\"jmax\":220"))
        assertTrue(junkJson.contains("\"disableJunk\":false"))
        assertTrue(junkJson.contains("\"s1\":0"))
        assertTrue(junkJson.contains("\"s2\":0"))

        val offJson = VelaNative.buildTunWarpJson(
            VelaWarpController.buildTunWarpPayload(
                mode = TunnelRoutingMode.FULL_WARP_AWG,
                identity = dummyIdentity,
                networkKey = "wifi_test",
                screenOn = true,
                awgJunkPreset = "off",
                awgI1Preset = "off",
            )
        )
        assertTrue(offJson.contains("\"jc\":0"))
        assertTrue(offJson.contains("\"disableJunk\":true"))
        assertTrue(offJson.contains("\"awgI1Preset\":\"off\""))
        assertTrue(offJson.contains("\"disableI1Decoy\":true"))

        val autoJunkAndI1Json = VelaNative.buildTunWarpJson(
            VelaWarpController.buildTunWarpPayload(
                mode = TunnelRoutingMode.FULL_WARP_AWG,
                identity = dummyIdentity,
                networkKey = "cell_beeline",
                screenOn = true,
                awgJunkPreset = "auto",
                awgI1Preset = "v4_dual_dns_stun",
            )
        )
        assertTrue(autoJunkAndI1Json.contains("\"jc\":3"))
        assertTrue(autoJunkAndI1Json.contains("\"jmin\":40"))
        assertTrue(autoJunkAndI1Json.contains("\"jmax\":90"))
        assertTrue(autoJunkAndI1Json.contains("\"awgI1Preset\":\"v4_dual_dns_stun\""))
        assertTrue(autoJunkAndI1Json.contains("\"disableI1Decoy\":false"))

        val dpiJson = VelaNative.buildTunWarpJson(
            app.velamirel.client.core.TunWarpConfigPayload(
                dpiOverridesOnly = true,
                dpiMethod = "oob",
                dpiTlsRec = false,
                dpiAnti16kb = true,
                dpiDropSack = true,
                dpiCustomArgs = "--ttl 4 --disorder",
            )
        )
        assertTrue(dpiJson.contains("\"dpiOverridesOnly\":true"))
        assertTrue(dpiJson.contains("\"dpiMethod\":\"oob\""))
        assertTrue(dpiJson.contains("\"dpiTlsRec\":false"))
        assertTrue(dpiJson.contains("\"dpiAnti16kb\":true"))
        assertTrue(dpiJson.contains("\"dpiDropSack\":true"))
        assertTrue(dpiJson.contains("\"dpiCustomArgs\":\"--ttl 4 --disorder\""))
    }

    @Test
    fun diagnosticsFormatterProducesStructuredReadableReportAndMasksSecrets() {
        assertEquals("[INFO]", VelaNative.formatNativeLevelTag(0))
        assertEquals("[WARN]", VelaNative.formatNativeLevelTag(1))
        assertEquals("[ERR]", VelaNative.formatNativeLevelTag(2))

        val skinHyper = app.velamirel.client.core.VelaDiagnosticsFormatter.detectOsSkin { k ->
            if (k == "ro.mi.os.version.name") "OS2.0.4.0.VNLMIXM" else ""
        }
        assertTrue(skinHyper.contains("HyperOS"))

        val skinOneUi = app.velamirel.client.core.VelaDiagnosticsFormatter.detectOsSkin { k ->
            if (k == "ro.build.version.oneui") "70000" else ""
        }
        assertEquals("One UI 7.0", skinOneUi)

        val device = app.velamirel.client.core.DeviceReportInfo(
            manufacturer = "Xiaomi",
            brand = "POCO",
            model = "2311DRK48G",
            deviceCode = "duchamp",
            androidRelease = "15",
            sdkInt = 35,
            securityPatch = "2026-11-01",
            osSkin = "HyperOS 2.0.4.0",
            buildDisplay = "OS2.0.4.0.VNLMIXM",
            primaryAbi = "arm64-v8a",
            appId = "app.velamirel.client",
            appVersion = "1.0.0-alpha1",
            generatedAt = "2026-12-17 23:50:00 +0300",
        )
        val tuning = app.velamirel.client.settings.VelaTuningSettings(
            dpiDesyncMethod = "oob",
            dpiTlsRecEnabled = false,
            dpiAnti16kbEnabled = true,
            dpiDropSackEnabled = true,
            dpiCustomArgs = "--ttl 4 --disorder",
            awgJunkPreset = "jc6_50_220",
            customDohUrl = "https://dns.example.org/dns-query?token=supersecret",
        )
        val report = app.velamirel.client.core.VelaDiagnosticsFormatter.buildReport(
            device = device,
            coreInfo = app.velamirel.client.core.VelaCoreInfo(engine = "velacore", version = "0.1.0"),
            masqueReady = true,
            vpnActive = true,
            isMobileNetwork = true,
            networkKey = "lte_25001",
            tuning = tuning,
            tunSnap = app.velamirel.client.core.TunTelemetrySnapshot(
                running = true,
                preset = "aggressive_16kb",
                rxBytes = 2_097_152L,
                txBytes = 512_000L,
                warpMode = "selective_split",
            ),
            warpState = app.velamirel.client.warp.WarpUiState(
                mode = TunnelRoutingMode.HYBRID_WARP_SPLIT,
                awgEnrolled = true,
                masqueEnrolled = true,
                awgConnected = true,
            ),
            autopilotState = app.velamirel.client.autopilot.AutopilotUiState(
                enabled = true,
                snapshot = app.velamirel.client.core.AutopilotStatusSnapshot(
                    state = "locked",
                    diagnosis = "ok",
                    activeLabel = "sni_double_disorder_clean",
                    ispAsn = "AS8359",
                ),
            ),
            dpiState = app.velamirel.client.dpi.DpiProxyUiState(),
            tgState = app.velamirel.client.tg.TelegramProxyState(),
            logs = listOf("[23:50:00.120] [INFO] vela-dpi ready"),
        )

        assertTrue(report.contains("[Устройство и ОС]"))
        assertTrue(report.contains("[Сеть и режим]"))
        assertTrue(report.contains("[DPI и Автопилот]"))
        assertTrue(report.contains("[WARP (AWG / MASQUE)]"))
        assertTrue(report.contains("[DNS и Smart-DNS]"))
        assertTrue(report.contains("[Прокси (SOCKS5 / Telegram)]"))
        assertTrue(report.contains("[Журнал событий (1 записей)]"))
        assertTrue(report.contains("Xiaomi 2311DRK48G"))
        assertTrue(report.contains("HyperOS 2.0.4.0"))
        assertTrue(report.contains("method=oob"))
        assertTrue(report.contains("customArgs=--ttl 4 --disorder"))
        assertTrue(report.contains("junk=jc6_50_220"))
        assertTrue(report.contains("https://dns.example.org"))
        assertTrue(report.contains("ytWarp=нет"))
        assertTrue(report.contains("strictPrivateDns=off"))
        assertFalse("Secret query parameter leaked in report", report.contains("supersecret"))

        // Verify tgSyncWithVpn backup parsing & diagnostics line
        val backupWithSync = """
            {
              "app": "velamirel",
              "schemaVersion": 1,
              "settings": {
                "tgSyncWithVpn": true
              }
            }
        """.trimIndent()
        val parsedSync = VelaBackupManager.parseBackupJson(backupWithSync)
        assertTrue(parsedSync.ok)
        assertEquals(true, parsedSync.tgSyncWithVpn)

        val syncReport = app.velamirel.client.core.VelaDiagnosticsFormatter.buildReport(
            device = device,
            coreInfo = null,
            masqueReady = false,
            vpnActive = false,
            isMobileNetwork = false,
            networkKey = "wifi_test",
            tuning = tuning.copy(tgSyncWithVpn = true, hybridYoutubeAlwaysWarp = true),
            tunSnap = null,
            warpState = app.velamirel.client.warp.WarpUiState(),
            autopilotState = app.velamirel.client.autopilot.AutopilotUiState(),
            dpiState = app.velamirel.client.dpi.DpiProxyUiState(),
            tgState = app.velamirel.client.tg.TelegramProxyState(),
            logs = emptyList(),
            strictPrivateDnsHost = "dns.adguard-dns.com",
        )
        assertTrue(syncReport.contains("syncWithVpn=да"))
        assertTrue(syncReport.contains("ytWarp=да"))
        assertTrue(syncReport.contains("strictPrivateDns=dns.adguard-dns.com"))
    }

    @Test
    fun packV14CuratedRuBypassListCoversMajorServicesAndProtectsBrowsers() {
        val ruApps = app.velamirel.client.settings.VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES
        assertTrue("Expected >= 140 curated RU packages, got ${ruApps.size}", ruApps.size >= 140)
        assertTrue(ruApps.contains("ru.sberbankmobile"))
        assertTrue(ruApps.contains("ru.gazprombank.android.mobilebank.app"))
        assertTrue(ruApps.contains("ru.gosuslugi.android"))
        assertTrue(ruApps.contains("ru.rostel"))
        assertTrue(ruApps.contains("ru.mts.mymts"))
        assertTrue(ruApps.contains("ru.rutube.app"))
        assertTrue(ruApps.contains("ru.okko.android"))
        assertFalse("Browsers must stay inside tunnel for YouTube/sites", ruApps.contains("com.yandex.browser"))
    }

    @Test
    fun masqueIpStackAndTransportOrderAlignTunV6WithIpPolicy() {
        // Default "auto" with assigned WARP IPv6 keeps real IPv6 on tun0 and ipPolicy="auto"
        assertEquals(
            false to "auto",
            MasqueConfigBuilder.resolveMasqueIpStack(
                ipStackMode = "auto",
                warpIpv4Only = false,
                masqueV6 = "2606:4700:110:82a5:a1cc:6d09:882d:9700",
            ),
        )
        // Explicit "dual_stack" with assigned WARP IPv6 also exposes real IPv6 on tun0
        assertEquals(
            false to "auto",
            MasqueConfigBuilder.resolveMasqueIpStack(
                ipStackMode = "dual_stack",
                warpIpv4Only = false,
                masqueV6 = "2606:4700:110::2",
            ),
        )
        // Explicit "ipv4_only" or warpIpv4Only=true keeps ULA sinkhole and passes ipPolicy="ipv4_only"
        assertEquals(
            true to "ipv4_only",
            MasqueConfigBuilder.resolveMasqueIpStack(
                ipStackMode = "ipv4_only",
                warpIpv4Only = false,
                masqueV6 = "2606:4700:110::2",
            ),
        )
        assertEquals(
            true to "ipv4_only",
            MasqueConfigBuilder.resolveMasqueIpStack(
                ipStackMode = "auto",
                warpIpv4Only = true,
                masqueV6 = "2606:4700:110::2",
            ),
        )
        // Missing/blank identity IPv6 falls back safely to ULA sinkhole + ipPolicy="ipv4_only"
        assertEquals(
            true to "ipv4_only",
            MasqueConfigBuilder.resolveMasqueIpStack(
                ipStackMode = "auto",
                warpIpv4Only = false,
                masqueV6 = null,
            ),
        )
        assertEquals(
            true to "ipv4_only",
            MasqueConfigBuilder.resolveMasqueIpStack(
                ipStackMode = "dual_stack",
                warpIpv4Only = false,
                masqueV6 = "   ",
            ),
        )

        // Transport order: auto/http3 try HTTP/3 first with HTTP/2 fallback; explicit/forced http2 is H2-only
        assertEquals(listOf("http3", "http2"), MasqueConfigBuilder.resolveMasqueTransports("auto", false))
        assertEquals(listOf("http3", "http2"), MasqueConfigBuilder.resolveMasqueTransports("http3", false))
        assertEquals(listOf("http2"), MasqueConfigBuilder.resolveMasqueTransports("http2", false))
        assertEquals(listOf("http2"), MasqueConfigBuilder.resolveMasqueTransports("auto", true))
        assertEquals(listOf("http2"), MasqueConfigBuilder.resolveMasqueTransports("http3", true))
    }

    @Test
    fun backupHandlesJsonNullsAndLegacyCmdArgsActivatesManualMode() {
        val withNulls = """
            {
              "app": "velamirel",
              "schemaVersion": 1,
              "settings": {
                "autopilotEnabled": null,
                "dpiCustomArgs": null,
                "warpIpv4Only": true,
                "dropQuicOn443": false
              }
            }
        """.trimIndent()
        val parsedNulls = VelaBackupManager.parseBackupJson(withNulls)
        assertTrue(parsedNulls.ok)
        assertNull(parsedNulls.autopilotEnabled)
        assertNull(parsedNulls.dpiCustomArgs)
        assertEquals(true, parsedNulls.warpIpv4Only)
        assertEquals(false, parsedNulls.dropQuicOn443)
        assertEquals(2, parsedNulls.importedKeys)

        val legacyWithArgs = """
            {
              "version": "0.2.0-pre-release7",
              "settings": {
                "byedpi_cmd_args": "-r1+s -s0+sm",
                "byedpi_drop_sack": true,
                "warp_manual_endpoint": "162.159.192.2:1014"
              }
            }
        """.trimIndent()
        val parsedLegacy = VelaBackupManager.parseBackupJson(legacyWithArgs)
        assertTrue(parsedLegacy.ok)
        assertEquals(true, parsedLegacy.dpiManualStrategyActive)
        assertEquals(true, parsedLegacy.dpiDropSackEnabled)
        assertEquals("162.159.192.2:1014", parsedLegacy.customWarpEndpoint)
    }

    @Test
    fun masqueConfigBuilderHandlesDot853StrictIpv6AndCustomDomainsWithoutAiOrGame() {
        val (epV4, epV6) = MasqueConfigBuilder.sanitizeMasqueEndpoints("[2001:db8::99999]:443")
        assertNull(epV4)
        assertNull(epV6)

        val payloadNoAiGame = MasqueConfigBuilder.buildStartPayload(
            transport = "auto",
            ipPolicy = "auto",
            allowLan = true,
            customEndpointV4 = null,
            customEndpointV6 = null,
            sni = null,
            warpOverrideUrl = null,
            providerUrl = null,
            aiDotSni = "dot.example.org:853",
            aiSplitEnabled = false,
            gameDnsEnabled = false,
            youtubeEuDoh = false,
            customSmartDomains = listOf("  custom.example.org  ", "second.example.net"),
        )
        assertEquals("selective", payloadNoAiGame.dnsMode)
        assertEquals(listOf("custom.example.org", "second.example.net"), payloadNoAiGame.customSmartDomains)

        val payloadDot = MasqueConfigBuilder.buildStartPayload(
            transport = "auto",
            ipPolicy = "auto",
            allowLan = true,
            customEndpointV4 = null,
            customEndpointV6 = null,
            sni = null,
            warpOverrideUrl = null,
            providerUrl = "https://dns.example.org/dns-query",
            aiDotSni = "dot.example.org:853",
            aiSplitEnabled = true,
            gameDnsEnabled = false,
            youtubeEuDoh = false,
            customSmartDomains = emptyList(),
        )
        val json = MasqueConfigBuilder.buildConfigJson(payloadDot)
        assertTrue("expected tls:// prefix for :853 DoT endpoint: $json", json.contains("tls://dot.example.org:853"))
    }

    @Test
    fun crossEngineTunSwitchTriggersCleanTeardownBeforeRebuild() {
        // Unified IP engine switches (AWG <-> MASQUE on 172.16.0.2 + same v6) keep tun0 open
        assertFalse(
            VelaVpnService.shouldTearDownTunBeforeRebuild(
                hasExisting = true,
                prevIsMasque = false,
                nextIsMasque = true,
                prevV4 = "172.16.0.2",
                nextV4 = "172.16.0.2",
                prevV6 = "2606:4700:110::2",
                nextV6 = "2606:4700:110::2",
            ),
        )
        assertFalse(
            VelaVpnService.shouldTearDownTunBeforeRebuild(
                hasExisting = true,
                prevIsMasque = true,
                nextIsMasque = false,
                prevV4 = "172.16.0.2",
                nextV4 = "172.16.0.2",
                prevV6 = "2606:4700:110::2",
                nextV6 = "2606:4700:110::2",
            ),
        )
        // Actual IPv4 address change triggers teardown-before-rebuild
        assertTrue(
            VelaVpnService.shouldTearDownTunBeforeRebuild(
                hasExisting = true,
                prevIsMasque = false,
                nextIsMasque = true,
                prevV4 = "10.10.10.1",
                nextV4 = "172.16.0.2",
                prevV6 = "fd00:7665:6c61::1",
                nextV6 = "2606:4700:110::2",
            ),
        )
        // IPv6 address change within same engine
        assertTrue(
            VelaVpnService.shouldTearDownTunBeforeRebuild(
                hasExisting = true,
                prevIsMasque = true,
                nextIsMasque = true,
                prevV4 = "172.16.0.2",
                nextV4 = "172.16.0.2",
                prevV6 = "fd00:7761:7270::2",
                nextV6 = "2606:4700:110::2",
            ),
        )
        // Cold start
        assertFalse(
            VelaVpnService.shouldTearDownTunBeforeRebuild(
                hasExisting = false,
                prevIsMasque = false,
                nextIsMasque = true,
                prevV4 = "10.10.10.1",
                nextV4 = "172.16.0.2",
                prevV6 = "fd00:7665:6c61::1",
                nextV6 = "2606:4700:110::2",
            ),
        )
        // Same-engine same-IP rebuild (e.g. app-exclusion edit)
        assertFalse(
            VelaVpnService.shouldTearDownTunBeforeRebuild(
                hasExisting = true,
                prevIsMasque = false,
                nextIsMasque = false,
                prevV4 = "172.16.0.2",
                nextV4 = "172.16.0.2",
                prevV6 = "fd00:7761:7270::2",
                nextV6 = "fd00:7761:7270::2",
            ),
        )
    }

    @Test
    fun legacyAiDotSniMigratesMalwToDefaultWhilePreservingCustomHosts() {
        assertEquals("d.webshiftvpn.ru", VelaSettingsStore.migrateLegacyAiDotSni("dns.malw.link"))
        assertEquals("d.webshiftvpn.ru", VelaSettingsStore.migrateLegacyAiDotSni("DNS.MALW.LINK"))
        assertEquals("d.webshiftvpn.ru", VelaSettingsStore.migrateLegacyAiDotSni(""))
        assertEquals("dns.comss.one", VelaSettingsStore.migrateLegacyAiDotSni("dns.comss.one"))
        // Keep sanitizeDotSni preserving backup values directly.
        assertEquals("dns.malw.link", VelaSettingsStore.sanitizeDotSni("dns.malw.link"))
    }

    @Test
    fun networkSplitManualDpiStrategiesRouteIndependentlyAndRoundtripBackup() {
        val base = VelaTuningSettings(
            dpiCustomArgs = "-r1+s -s0+sm",
            dpiManualStrategyActive = true,
            dpiActiveStrategyName = "WiFi-Home",
            dpiSplitByNetwork = false,
            dpiMobileCustomArgs = "--mss 216 -d1 -s0+sm",
            dpiMobileManualStrategyActive = true,
            dpiMobileActiveStrategyName = "LTE-Fast",
        )
        // When split is disabled, both Wi-Fi and Mobile use the shared Wi-Fi slot.
        assertEquals("-r1+s -s0+sm", VelaDpiProxyController.effectiveCustomArgs(base, isMobile = false))
        assertEquals("-r1+s -s0+sm", VelaDpiProxyController.effectiveCustomArgs(base, isMobile = true))
        assertEquals("WiFi-Home", VelaDpiProxyController.effectiveStrategyName(base, isMobile = true))
        assertTrue(VelaDpiProxyController.isManualCustomStrategyActive(base, isMobile = true))

        // When split is enabled, Mobile switches independently to its dedicated slot.
        val split = base.copy(dpiSplitByNetwork = true)
        assertEquals("-r1+s -s0+sm", VelaDpiProxyController.effectiveCustomArgs(split, isMobile = false))
        assertEquals("--mss 216 -d1 -s0+sm", VelaDpiProxyController.effectiveCustomArgs(split, isMobile = true))
        assertEquals("LTE-Fast", VelaDpiProxyController.effectiveStrategyName(split, isMobile = true))
        assertTrue(VelaDpiProxyController.isManualCustomStrategyActive(split, isMobile = true))

        // Mobile slot inactive falls back to Autopilot while Wi-Fi stays manual.
        val mobileAuto = split.copy(dpiMobileManualStrategyActive = false)
        assertTrue(VelaDpiProxyController.isManualCustomStrategyActive(mobileAuto, isMobile = false))
        assertFalse(VelaDpiProxyController.isManualCustomStrategyActive(mobileAuto, isMobile = true))

        // Backup JSON parses all 4 network-split fields cleanly.
        val json = """
            {
              "app": "velamirel",
              "schemaVersion": 1,
              "version": "1.0.0-alpha6",
              "settings": {
                "dpiSplitByNetwork": true,
                "dpiMobileCustomArgs": "--mss 216 -d1",
                "dpiMobileManualStrategyActive": true,
                "dpiMobileActiveStrategyName": "LTE-Test"
              }
            }
        """.trimIndent()
        val parsed = VelaBackupManager.parseBackupJson(json)
        assertEquals(true, parsed.dpiSplitByNetwork)
        assertEquals("--mss 216 -d1", parsed.dpiMobileCustomArgs)
        assertEquals(true, parsed.dpiMobileManualStrategyActive)
        assertEquals("LTE-Test", parsed.dpiMobileActiveStrategyName)
    }

    @Test
    fun alpha6SiteFilterAutoModeAndNetworkProbeContractsHold() {
        // 1. Domain list normalization & formatting (including full forum URLs like 4PDA)
        val normalized = VelaSettingsStore.normalizeDomainList(
            "https://*.Gosuslugi.RU/lk, ozon.ru:443;\nvk.com ozon.ru invalid_host http://sberbank.ru."
        )
        assertEquals(listOf("gosuslugi.ru", "ozon.ru", "vk.com", "sberbank.ru"), normalized)
        assertEquals("gosuslugi.ru,ozon.ru,vk.com,sberbank.ru", VelaSettingsStore.formatDomainList(normalized))
        assertEquals(
            listOf("4pda.to"),
            VelaSettingsStore.normalizeDomainList("https://4pda.to/forum/index.php?showforum=123"),
        )

        // 2. Per-network routing mode resolution
        val base = VelaTuningSettings(
            modeSplitByNetwork = false,
            wifiRoutingMode = "full_warp_masque",
            mobileRoutingMode = "dpi_only",
        )
        assertEquals(
            TunnelRoutingMode.HYBRID_WARP_SPLIT,
            VelaWarpController.resolveModeForNetwork(base, isMobile = false, fallback = TunnelRoutingMode.HYBRID_WARP_SPLIT),
        )
        val split = base.copy(modeSplitByNetwork = true)
        assertEquals(
            TunnelRoutingMode.FULL_WARP_MASQUE,
            VelaWarpController.resolveModeForNetwork(split, isMobile = false, fallback = TunnelRoutingMode.HYBRID_WARP_SPLIT),
        )
        assertEquals(
            TunnelRoutingMode.DPI_ONLY,
            VelaWarpController.resolveModeForNetwork(split, isMobile = true, fallback = TunnelRoutingMode.HYBRID_WARP_SPLIT),
        )
        val blankSlot = split.copy(mobileRoutingMode = "")
        assertEquals(
            TunnelRoutingMode.FULL_WARP_AWG,
            VelaWarpController.resolveModeForNetwork(blankSlot, isMobile = true, fallback = TunnelRoutingMode.FULL_WARP_AWG),
        )

        // 3. Backup JSON parses all 4 new keys
        val json = """
            {
              "app": "velamirel",
              "schemaVersion": 1,
              "version": "1.0.0-alpha6",
              "settings": {
                "customSplitDomains": "https://4pda.to/forum/index.php?showforum=123, rutracker.org",
                "customBypassDomains": "https://*.Gosuslugi.RU/, ozon.ru",
                "modeSplitByNetwork": true,
                "wifiRoutingMode": "full_warp_masque",
                "mobileRoutingMode": "hybrid_split"
              }
            }
        """.trimIndent()
        val parsed = VelaBackupManager.parseBackupJson(json)
        assertTrue(parsed.ok)
        assertEquals("4pda.to,rutracker.org", parsed.customSplitDomains)
        assertEquals("gosuslugi.ru,ozon.ru", parsed.customBypassDomains)
        assertEquals(true, parsed.modeSplitByNetwork)
        assertEquals("full_warp_masque", parsed.wifiRoutingMode)
        assertEquals("hybrid_split", parsed.mobileRoutingMode)

        // 4. NetworkModeProbe recommendation matrix (all 6 branches)
        assertEquals(
            TunnelRoutingMode.HYBRID_WARP_SPLIT to "dpi_and_awg",
            NetworkModeProbe.recommend(dpiOk = true, dpiRttMs = 110, awgOk = true, awgRttMs = 55, masqueOk = true, masqueRttMs = 80),
        )
        assertEquals(
            TunnelRoutingMode.DPI_ONLY to "dpi_fast_masque_backup",
            NetworkModeProbe.recommend(dpiOk = true, dpiRttMs = 110, awgOk = false, awgRttMs = 0, masqueOk = true, masqueRttMs = 95),
        )
        assertEquals(
            TunnelRoutingMode.DPI_ONLY to "dpi_only",
            NetworkModeProbe.recommend(dpiOk = true, dpiRttMs = 120, awgOk = false, awgRttMs = 0, masqueOk = false, masqueRttMs = 0),
        )
        assertEquals(
            TunnelRoutingMode.FULL_WARP_AWG to "awg_only",
            NetworkModeProbe.recommend(dpiOk = false, dpiRttMs = 0, awgOk = true, awgRttMs = 62, masqueOk = true, masqueRttMs = 88),
        )
        assertEquals(
            TunnelRoutingMode.FULL_WARP_MASQUE to "masque_only",
            NetworkModeProbe.recommend(dpiOk = false, dpiRttMs = 0, awgOk = false, awgRttMs = 0, masqueOk = true, masqueRttMs = 110),
        )
        assertEquals(
            null to "regional_whitelist",
            NetworkModeProbe.recommend(dpiOk = false, dpiRttMs = 0, awgOk = false, awgRttMs = 0, masqueOk = false, masqueRttMs = 0, runetOk = true),
        )
        assertEquals(
            null to "all_blocked",
            NetworkModeProbe.recommend(dpiOk = false, dpiRttMs = 0, awgOk = false, awgRttMs = 0, masqueOk = false, masqueRttMs = 0),
        )
    }

    @Test
    fun customAwgConfigParserAndPayloadHandleWarpAndGenericAwg() {
        val fakePriv = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { (it + 1).toByte() })
        val fakePeer = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { (it + 33).toByte() })
        val fakePsk = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { (it + 65).toByte() })

        // 1. Cloudflare WARP AWG config matching WARPv1_32 structure (synthetic key only)
        val warpConf = """
            [Interface]
            PrivateKey = $fakePriv
            Address = 172.16.0.2, 2606:4700:110:8619::2
            DNS = 1.1.1.1, 1.0.0.1
            MTU = 1280
            S1 = 0
            S2 = 0
            S3 = 0
            S4 = 0
            Jc = 4
            Jmin = 40
            Jmax = 70
            H1 = 1
            H2 = 2
            H3 = 3
            H4 = 4
            I1 = <b 0xce00000001deadbeef>

            [Peer]
            PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 162.159.192.2:1014
        """.trimIndent()
        val parsedWarp = app.velamirel.client.warp.CustomAwgConfigParser.parse(warpConf, "WARPv1_32.conf")
        assertTrue(parsedWarp is app.velamirel.client.warp.CustomAwgParseResult.Success)
        val okWarp = parsedWarp as app.velamirel.client.warp.CustomAwgParseResult.Success
        assertEquals("WARPv1_32", okWarp.profile.label)
        assertTrue(okWarp.profile.isCloudflareWarp)
        assertEquals("172.16.0.2", okWarp.profile.addressV4)
        assertEquals("2606:4700:110:8619::2", okWarp.profile.addressV6)
        assertEquals("162.159.192.2:1014", okWarp.profile.endpoint)
        assertEquals(4, okWarp.profile.jc)
        assertEquals(40, okWarp.profile.jmin)
        assertEquals(70, okWarp.profile.jmax)
        assertEquals("<b 0xce00000001deadbeef>", okWarp.profile.i1)
        assertTrue(okWarp.warnings.isEmpty())

        val warpPayload = VelaWarpController.buildTunWarpPayload(
            mode = TunnelRoutingMode.HYBRID_WARP_SPLIT,
            identity = null,
            networkKey = "wifi_1",
            screenOn = true,
            customSplitDomains = "4pda.to",
            customBypassDomains = "gosuslugi.ru",
            customProfile = okWarp.profile,
            customFallbackCfEndpoints = true,
        )
        assertEquals(1, warpPayload.mode)
        assertEquals(fakePriv, warpPayload.privateKey)
        assertEquals("162.159.192.2:1014", warpPayload.customEndpoint)
        assertTrue(warpPayload.isCloudflareAnycast)
        assertFalse(warpPayload.strictCustomEndpoint)
        assertEquals("custom", warpPayload.awgI1Preset)
        assertEquals("<b 0xce00000001deadbeef>", warpPayload.customI1)
        assertEquals("4pda.to", warpPayload.customSplitDomains)
        assertEquals("gosuslugi.ru", warpPayload.customBypassDomains)

        val strictWarpPayload = VelaWarpController.buildTunWarpPayload(
            mode = TunnelRoutingMode.FULL_WARP_AWG,
            identity = null,
            networkKey = "wifi_1",
            screenOn = true,
            ipv4Only = true,
            customProfile = okWarp.profile,
            customFallbackCfEndpoints = false,
        )
        assertTrue(strictWarpPayload.strictCustomEndpoint)
        assertEquals("", strictWarpPayload.addressV6)

        // 2. Generic non-Cloudflare AmneziaWG 2.0 config (PSK, S1..S4, H1 range, DNS, I1..I2, hostname)
        val awgConf = """
            [Interface]
            PrivateKey = $fakePriv
            Address = 10.8.1.2/32
            DNS = 10.8.0.1, 1.1.1.1
            Jc = 5
            Jmin = 50
            Jmax = 120
            S1 = 20
            S2 = 12
            S3 = 4
            S4 = 8
            H1 = 100-200
            H2 = 300
            H3 = 2147483648-3000000000
            I1 = <b 0x0102><r 8>
            I2 = <rc 4><rd 4><c><t>

            [Peer]
            PublicKey = $fakePeer
            PresharedKey = $fakePsk
            Endpoint = awg.example.net:51820
        """.trimIndent()
        val okAwg = app.velamirel.client.warp.CustomAwgConfigParser.parse(awgConf)
            as app.velamirel.client.warp.CustomAwgParseResult.Success
        assertFalse(okAwg.profile.isCloudflareWarp)
        assertEquals(fakePsk, okAwg.profile.presharedKey)
        assertEquals(100L, okAwg.profile.h1)
        assertEquals(200L, okAwg.profile.h1Max)
        assertEquals(300L, okAwg.profile.h2)
        assertEquals(300L, okAwg.profile.h2Max)
        assertEquals(2147483648L, okAwg.profile.h3)
        assertEquals(3000000000L, okAwg.profile.h3Max)
        assertEquals("10.8.0.1", okAwg.profile.firstDnsV4())
        assertTrue(okAwg.profile.isAwg2())
        assertEquals(2, okAwg.profile.customICount())
        assertFalse(okAwg.warnings.contains("s3_s4_nonzero"))
        assertTrue(okAwg.profile.toSummary().hasHeaderRanges)
        assertEquals(4, okAwg.profile.toSummary().s3)
        assertEquals(8, okAwg.profile.toSummary().s4)

        val awgPayload = VelaWarpController.buildTunWarpPayload(
            mode = TunnelRoutingMode.FULL_WARP_AWG,
            identity = null,
            networkKey = "lte_1",
            screenOn = true,
            customProfile = okAwg.profile,
            customFallbackCfEndpoints = true,
        )
        assertFalse(awgPayload.isCloudflareAnycast)
        assertTrue(awgPayload.strictCustomEndpoint)
        assertEquals(fakePsk, awgPayload.presharedKey)
        assertEquals(20, awgPayload.s1)
        assertEquals(12, awgPayload.s2)
        assertEquals(4, awgPayload.s3)
        assertEquals(8, awgPayload.s4)
        assertEquals(100L, awgPayload.h1)
        assertEquals(200L, awgPayload.h1Max)
        assertEquals(2147483648L, awgPayload.h3)
        assertEquals(3000000000L, awgPayload.h3Max)
        assertEquals("10.8.0.1", awgPayload.customDnsV4)

        // 3. Invalid key and invalid I1 rejection
        assertTrue(
            app.velamirel.client.warp.CustomAwgConfigParser.parse("[Interface]\nPrivateKey = bad\n[Peer]\nPublicKey = $fakePeer\nEndpoint = 1.2.3.4:500")
                is app.velamirel.client.warp.CustomAwgParseResult.Error
        )
        assertTrue(
            app.velamirel.client.warp.CustomAwgConfigParser.parse("[Interface]\nPrivateKey = $fakePriv\nI1 = <b 0xabc>\n[Peer]\nPublicKey = $fakePeer\nEndpoint = 1.2.3.4:500")
                is app.velamirel.client.warp.CustomAwgParseResult.Error
        )

        // 4. Non-secret boolean keys round-trip in backup without exporting keys
        val backupJson = """
            {
              "app": "velamirel",
              "schemaVersion": 1,
              "settings": {
                "customAwgConfigEnabled": true,
                "customAwgFallbackCfEndpoints": false
              }
            }
        """.trimIndent()
        val parsedBackup = VelaBackupManager.parseBackupJson(backupJson)
        assertTrue(parsedBackup.ok)
        assertEquals(true, parsedBackup.customAwgConfigEnabled)
        assertEquals(false, parsedBackup.customAwgFallbackCfEndpoints)
    }

    @Test
    fun quicVersionNegotiationAndModeSwitchGenGuard() {
        val validVn = ByteArray(11).apply {
            this[0] = 0xF0.toByte()
            this[10] = 1
            this[1] = 0
            this[2] = 0
            this[3] = 0
            this[4] = 0
        }
        assertTrue(NetworkModeProbe.isValidQuicVersionNegotiationReply(validVn, validVn.size))

        val shortPkt = byteArrayOf(0xF0.toByte(), 0, 0, 0, 0, 0)
        assertFalse(NetworkModeProbe.isValidQuicVersionNegotiationReply(shortPkt, shortPkt.size))

        val nonZeroVersion = ByteArray(20).apply {
            this[0] = 0xC0.toByte()
            this[4] = 1
        }
        assertFalse(NetworkModeProbe.isValidQuicVersionNegotiationReply(nonZeroVersion, nonZeroVersion.size))

        val shortHeader = ByteArray(20).apply {
            this[0] = 0x40
        }
        assertFalse(NetworkModeProbe.isValidQuicVersionNegotiationReply(shortHeader, shortHeader.size))

        assertTrue(app.velamirel.client.vpn.VelaVpnService.shouldSuppressModeOverride(requestedGen = 5L, appliedGen = 4L))
        assertFalse(app.velamirel.client.vpn.VelaVpnService.shouldSuppressModeOverride(requestedGen = 5L, appliedGen = 5L))
    }

    @Test
    fun networkModeProbeResolvesBestDpiArgsAndTrueDomainRtt() {
        assertEquals(
            "-d 1 -s 0+sm",
            NetworkModeProbe.resolveDpiProbeArgs(
                manualActive = true,
                manualArgs = "  -d 1 -s 0+sm  ",
                autopilotArgs = "-r 1+s",
            ),
        )
        assertEquals(
            "-r 1+s",
            NetworkModeProbe.resolveDpiProbeArgs(
                manualActive = false,
                manualArgs = "-d 1 -s 0+sm",
                autopilotArgs = "  -r 1+s  ",
            ),
        )
        assertEquals(
            "-r 1+s",
            NetworkModeProbe.resolveDpiProbeArgs(
                manualActive = true,
                manualArgs = "   ",
                autopilotArgs = "-r 1+s",
            ),
        )
        val fallbackArgs = NetworkModeProbe.resolveDpiProbeArgs(
            manualActive = false,
            manualArgs = "",
            autopilotArgs = "   ",
        )
        assertTrue(fallbackArgs.contains("-At,r,s"))

        val withDomains = app.velamirel.client.core.CustomStrategyProbeResult(
            ok = true,
            handshakeMs = 240,
            totalMs = 810L,
            domains = listOf(
                app.velamirel.client.core.DomainProbeItem(host = "a.example", ok = false, rttMs = 10),
                app.velamirel.client.core.DomainProbeItem(host = "www.youtube.com", ok = true, rttMs = 132),
                app.velamirel.client.core.DomainProbeItem(host = "i.ytimg.com", ok = true, rttMs = 84),
            ),
        )
        assertEquals(84, NetworkModeProbe.selectBestDpiRttMs(withDomains))

        val withHandshakeOnly = app.velamirel.client.core.CustomStrategyProbeResult(
            ok = true,
            handshakeMs = 165,
            totalMs = 500L,
            domains = emptyList(),
        )
        assertEquals(165, NetworkModeProbe.selectBestDpiRttMs(withHandshakeOnly))

        val withTotalOnly = app.velamirel.client.core.CustomStrategyProbeResult(
            ok = true,
            handshakeMs = 0,
            totalMs = 312L,
            domains = emptyList(),
        )
        assertEquals(312, NetworkModeProbe.selectBestDpiRttMs(withTotalOnly))
    }

    @Test
    fun masqueStartupInvalidatesResultForAnOlderPhysicalNetworkGeneration() {
        val snapshot = PhysicalNetworkSnapshot(null, 12L, false, false, 1)
        assertFalse(VelaVpnService.hasPhysicalNetworkChanged(snapshot, snapshot.copy()))
        assertTrue(VelaVpnService.hasPhysicalNetworkChanged(snapshot, snapshot.copy(generation = 13L)))
        assertTrue(VelaVpnService.hasPhysicalNetworkChanged(snapshot, null))
        assertTrue(VelaVpnService.hasPhysicalNetworkChanged(null, snapshot))
    }

    @Test
    fun masqueWatchdogKeepsHttp3WithIdleOrLowTraffic() {
        assertFalse(VelaVpnService.shouldTriggerMasqueH2Watchdog(6_000L, 0L, 0L))
        // Wi-Fi reproduction: DNS took 4386 ms, with 2142 B sent and 878 B received.
        assertFalse(VelaVpnService.shouldTriggerMasqueH2Watchdog(7_439L, 2_142L, 878L))
    }

    @Test
    fun masqueWatchdogDefaultsAccentAndWhatsNewLogicWork() {
        // 1. Faster MASQUE H3 -> H2 watchdog thresholds
        assertFalse(VelaVpnService.shouldTriggerMasqueH2Watchdog(5_999L, 10_000L, 0L))
        assertTrue(VelaVpnService.shouldTriggerMasqueH2Watchdog(6_000L, 4_096L, 1_024L))
        assertFalse(VelaVpnService.shouldTriggerMasqueH2Watchdog(6_500L, 24_576L, 12_288L))
        assertTrue(VelaVpnService.shouldTriggerMasqueH2Watchdog(8_000L, 24_576L, 12_288L))

        // 2. 30-min H3 blackhole cache TTL
        VelaVpnService.markMasqueH3Blackholed("cell_test_v101", nowMs = 1_000L)
        assertTrue(VelaVpnService.isMasqueH3BlackholedForNetwork("cell_test_v101", nowMs = 1_000L + 60_000L))
        assertFalse(VelaVpnService.isMasqueH3BlackholedForNetwork("cell_test_v101", nowMs = 1_000L + 30L * 60L * 1_000L + 1L))

        // 3. New install defaults (LOCK-07 HTTP:80 default for zero-cutoff TG media, Classic teal preset)
        val defaults = VelaTuningSettings()
        assertTrue(defaults.tgHttp80Enabled)
        assertTrue(VelaSettingsStore.migrateLegacyTgHttp80(rawValue = false, alreadyMigrated = false))
        assertFalse(VelaSettingsStore.migrateLegacyTgHttp80(rawValue = false, alreadyMigrated = true))
        assertTrue(defaults.autoCheckUpdates)
        assertTrue(defaults.showWhatsNewOnUpdate)
        assertEquals(VelaAccentPreset.CLASSIC_TEAL, VelaAccentPreset.fromKey("classic_teal"))
        assertEquals(0xFF5CE1E6.toInt(), VelaAccentPreset.CLASSIC_TEAL.primaryArgb)
        assertEquals(0xFF3DD68C.toInt(), VelaAccentPreset.CLASSIC_TEAL.glowArgb)

        // 4. What's New auto-show logic
        assertTrue(
            VelaSettingsStore.shouldAutoShowWhatsNewLogic(
                lastSeenVersionCode = 0,
                showWhatsNewOnUpdate = true,
                currentVersionCode = 11,
            )
        )
        assertTrue(
            VelaSettingsStore.shouldAutoShowWhatsNewLogic(
                lastSeenVersionCode = 10,
                showWhatsNewOnUpdate = true,
                currentVersionCode = 11,
            )
        )
        assertFalse(
            VelaSettingsStore.shouldAutoShowWhatsNewLogic(
                lastSeenVersionCode = 10,
                showWhatsNewOnUpdate = false,
                currentVersionCode = 11,
            )
        )
        assertFalse(
            VelaSettingsStore.shouldAutoShowWhatsNewLogic(
                lastSeenVersionCode = 11,
                showWhatsNewOnUpdate = true,
                currentVersionCode = 11,
            )
        )

        // 5. Backup round-trip for new updater / What's New flags
        val backupJson = """
            {
              "app": "velamirel",
              "schemaVersion": 1,
              "settings": {
                "autoCheckUpdates": false,
                "showWhatsNewOnUpdate": false
              }
            }
        """.trimIndent()
        val parsed = VelaBackupManager.parseBackupJson(backupJson)
        assertTrue(parsed.ok)
        assertEquals(false, parsed.autoCheckUpdates)
        assertEquals(false, parsed.showWhatsNewOnUpdate)
        // 6. One-time HTTP 80 restore migration (LOCK-07) preserves future user opt-out
        assertTrue(VelaSettingsStore.migrateLegacyTgHttp80(rawValue = true, alreadyMigrated = false))
        assertTrue(VelaSettingsStore.migrateLegacyTgHttp80(rawValue = false, alreadyMigrated = false))
        assertTrue(VelaSettingsStore.migrateLegacyTgHttp80(rawValue = true, alreadyMigrated = true))
        assertFalse(VelaSettingsStore.migrateLegacyTgHttp80(rawValue = false, alreadyMigrated = true))

        // 7. Mid-session MASQUE H3 delta stall detection
        assertEquals(0 to false, VelaVpnService.evaluateMasqueH3MidSessionStall(10_000L, 50_000L, 20_000L, 60_000L, 2))
        assertEquals(1 to false, VelaVpnService.evaluateMasqueH3MidSessionStall(10_000L, 50_000L, 14_096L, 50_000L, 0))
        assertEquals(2 to false, VelaVpnService.evaluateMasqueH3MidSessionStall(14_096L, 50_000L, 18_192L, 50_000L, 1))
        assertEquals(3 to true, VelaVpnService.evaluateMasqueH3MidSessionStall(18_192L, 50_000L, 22_288L, 50_000L, 2))
        assertEquals(2 to true, VelaVpnService.evaluateMasqueH3MidSessionStall(10_000L, 50_000L, 34_576L, 50_000L, 1))

        // 8. Runtime MASQUE fatal error recovery (Beeline TUNNEL_CLOSED after 25 KB on H3)
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.NONE,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("connected", null, "http3", "http3", false, 0, Long.MAX_VALUE),
        )
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.ESCALATE_H2,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("error", "TUNNEL_CLOSED", "http3", "http3", false, 0, Long.MAX_VALUE),
        )
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.ESCALATE_H2,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("disconnected", "TUNNEL_CLOSED", null, "http3", false, 0, Long.MAX_VALUE),
        )
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.RECOVER_IN_PLACE,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("error", "TUNNEL_CLOSED", "http2", "http2", true, 0, Long.MAX_VALUE),
        )
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.NONE,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("error", "TUNNEL_CLOSED", "http2", "http2", true, 1, 5_000L),
        )
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.RESTART_SESSION,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("error", "TUNNEL_CLOSED", "http2", "http2", true, 1, 8_000L),
        )
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.NONE,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("error", "TUNNEL_CLOSED", "http2", "http2", true, 3, 12_000L),
        )
        assertEquals(
            VelaVpnService.Companion.MasqueErrorAction.RESTART_SESSION,
            VelaVpnService.evaluateMasqueRuntimeErrorAction("error", "TUNNEL_CLOSED", "http2", "http2", true, 3, 21_000L),
        )
    }

    @Test
    fun masqueHandoverWatchdogLooksOnlyAtTrafficOnTheNewNetwork() {
        val idle = VelaVpnService.Companion.MasqueTrafficWindow(30_000L, 0L)
        assertFalse(idle.record(30_000L, 0L))
        assertFalse(VelaVpnService.shouldTriggerMasqueH2Watchdog(8_000L, idle.txBytes, idle.rxBytes))

        val stalled = VelaVpnService.Companion.MasqueTrafficWindow(30_000L, 50_000L)
        assertFalse(stalled.record(34_096L, 50_000L))
        assertTrue(VelaVpnService.shouldTriggerMasqueH2Watchdog(6_000L, stalled.txBytes, stalled.rxBytes))
    }

    @Test
    fun masqueTrafficWindowRecoversFromMissingBaselineAndNativeReset() {
        val window = VelaVpnService.Companion.MasqueTrafficWindow(null, null)
        assertFalse(window.record(100_000L, 100_000L))
        assertEquals(0L, window.txBytes)
        assertEquals(0L, window.rxBytes)
        assertFalse(window.record(104_096L, 104_096L))
        assertFalse(VelaVpnService.shouldTriggerMasqueH2Watchdog(6_000L, window.txBytes, window.rxBytes))

        assertTrue(window.record(1_500L, 0L))
        assertEquals(1_500L, window.txBytes)
        assertEquals(0L, window.rxBytes)
        assertFalse(window.record(5_596L, 0L))
        assertTrue(VelaVpnService.shouldTriggerMasqueH2Watchdog(6_000L, window.txBytes, window.rxBytes))
    }

    @Test
    fun physicalNetworkTrackerDetectsSameHandleAddressAndClatSettlement() {
        val sigA = PhysicalNetworkTracker.buildAddressSignature(
            isMobile = false,
            rawAddresses = listOf("2001:db8::1", "192.168.0.117"),
            nat64Prefix = null,
        )
        val sigAReordered = PhysicalNetworkTracker.buildAddressSignature(
            isMobile = false,
            rawAddresses = listOf("192.168.0.117", "2001:db8::1", " "),
            nat64Prefix = "",
        )
        val sigB = PhysicalNetworkTracker.buildAddressSignature(
            isMobile = false,
            rawAddresses = listOf("192.168.0.120", "2001:db8::1"),
            nat64Prefix = null,
        )
        val sigClat = PhysicalNetworkTracker.buildAddressSignature(
            isMobile = true,
            rawAddresses = listOf("10.178.255.179"),
            nat64Prefix = "64:ff9b::/96",
        )
        assertEquals(sigA, sigAReordered)
        assertEquals("", PhysicalNetworkTracker.buildAddressSignature(false, listOf("", " "), null))

        // Different handle always triggers handover
        assertTrue(PhysicalNetworkTracker.shouldTriggerPhysicalHandover(10L, 20L, sigA, sigA))
        // Same handle with DHCP/CLAT IP change triggers handover
        assertTrue(PhysicalNetworkTracker.shouldTriggerPhysicalHandover(10L, 10L, sigA, sigB))
        assertTrue(PhysicalNetworkTracker.shouldTriggerPhysicalHandover(10L, 10L, "", sigClat))
        // Identical signature or transient empty address on same handle does NOT trigger handover
        assertFalse(PhysicalNetworkTracker.shouldTriggerPhysicalHandover(10L, 10L, sigA, sigAReordered))
        assertFalse(PhysicalNetworkTracker.shouldTriggerPhysicalHandover(10L, 10L, sigA, ""))
        assertFalse(PhysicalNetworkTracker.shouldTriggerPhysicalHandover(-1L, -1L, "", sigA))
    }

    @Test
    fun syncTuningForManualModeSelectionUpdatesOnlyActiveNetworkSlot() {
        val base = VelaTuningSettings(
            modeSplitByNetwork = true,
            wifiRoutingMode = TunnelRoutingMode.DPI_ONLY.key,
            mobileRoutingMode = TunnelRoutingMode.FULL_WARP_AWG.key,
            engineOperatingMode = "dpi_only",
        )
        val onMobile = VelaWarpController.syncTuningForManualModeSelection(
            current = base,
            mode = TunnelRoutingMode.FULL_WARP_MASQUE,
            isMobile = true,
        )
        assertEquals("warp_only", onMobile.engineOperatingMode)
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE.key, onMobile.mobileRoutingMode)
        assertEquals(TunnelRoutingMode.DPI_ONLY.key, onMobile.wifiRoutingMode)

        val onWifi = VelaWarpController.syncTuningForManualModeSelection(
            current = onMobile,
            mode = TunnelRoutingMode.HYBRID_WARP_SPLIT,
            isMobile = false,
        )
        assertEquals("auto_mixed", onWifi.engineOperatingMode)
        assertEquals(TunnelRoutingMode.HYBRID_WARP_SPLIT.key, onWifi.wifiRoutingMode)
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE.key, onWifi.mobileRoutingMode)

        val unsplit = base.copy(modeSplitByNetwork = false)
        val updatedUnsplit = VelaWarpController.syncTuningForManualModeSelection(
            current = unsplit,
            mode = TunnelRoutingMode.FULL_WARP_MASQUE,
            isMobile = true,
        )
        assertEquals("warp_only", updatedUnsplit.engineOperatingMode)
        assertEquals(TunnelRoutingMode.FULL_WARP_AWG.key, updatedUnsplit.mobileRoutingMode)
        assertEquals(TunnelRoutingMode.DPI_ONLY.key, updatedUnsplit.wifiRoutingMode)
    }
}

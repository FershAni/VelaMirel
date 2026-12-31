package app.velamirel.xraylab

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.KeyGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RelayJsonTest {
    @get:Rule val folder = TemporaryFolder()
    private val id = "00000000-0000-4000-8000-000000000194"
    private val vmess = """
        {"protocol":"vmess","settings":{"vnext":[{"address":"vm.example","port":8080,
        "users":[{"id":"$id","alterId":0,"security":"auto"}]}]},
        "streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/feed","headers":{}}}}
    """.trimIndent()
    private val trojan = """
        {"protocol":"trojan","settings":{"servers":[{"address":"tr.example","port":443,"password":"demo-value"}]},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"front.example","allowInsecure":false}}}
    """.trimIndent()
    private val singVmess = """
        {"type":"vmess","server":"vm.example","server_port":8080,"uuid":"$id",
        "security":"auto","alter_id":0,"transport":{"type":"ws","path":"/feed"}}
    """.trimIndent()
    private val singTrojan = """
        {"type":"trojan","server":"tr.example","server_port":443,"password":"demo-value",
        "tls":{"enabled":true,"server_name":"front.example","insecure":false}}
    """.trimIndent()
    private val clash = """
        proxies:
          - {name: one, type: vmess, server: vm.example, port: 8080, uuid: $id, alterId: 0, cipher: auto, tls: false, network: ws, ws-opts: {path: /feed}}
          - {name: two, type: trojan, server: tr.example, port: 443, password: demo-value, sni: front.example, skip-cert-verify: false}
    """.trimIndent()

    private fun group(vararg outbounds: String) = """{"outbounds":[${outbounds.joinToString(",")}]}"""

    private fun vless(index: Int) = """
        {"protocol":"vless","settings":{"vnext":[{"address":"v$index.example","port":443,
        "users":[{"id":"$id","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls"}}
    """.trimIndent()

    @Test fun prefixedXrayArrayKeepsEightVlessAndOneDistinctVmessWebSocket() {
        val groups = (1..8).map { group(vless(it)) } + (1..9).map {
            """{"remarks":"Copy $it","outbounds":[$vmess]}"""
        }
        val body = "#profile-title: Sample\n" + groups.joinToString(prefix = "[", postfix = "]")
        val report = SubscriptionHttp.readResponse(body.byteInputStream(), -1L)
        assertEquals(17, report.total)
        assertEquals((1..8).map { "v$it.example" } + "vm.example", report.profiles.map { it.host })
        assertEquals(mapOf(ImportReason.DUPLICATE to 8), report.counts)
        val ws = report.profiles.last()
        assertEquals("ws", ws.network)
        assertTrue(ws.subscriptionLink().startsWith("vmess://"))
        val local = readProfileDocument(body.byteInputStream(), "auto")
        assertEquals(DocumentKind.XRAY_JSON, local.kind)
        assertEquals(report.profiles, local.batch.profiles)
        assertEquals(8, local.batch.duplicates)
        assertEquals(0, local.batch.skipped)
        assertTrue(local.batch.sources.isEmpty())
    }

    @Test fun singBoxAndClashYamlMatchXrayForBothRelays() {
        val expected = parseSubscriptionReport(group(vmess, trojan)).profiles
        assertEquals(listOf("vm.example", "tr.example"), expected.map { it.host })
        assertTrue(expected.last().subscriptionLink().startsWith("trojan://"))
        for ((body, kind) in listOf(
            group(singVmess, singTrojan) to DocumentKind.SING_BOX_JSON,
            clash to DocumentKind.CLASH,
        )) {
            val report = SubscriptionHttp.readResponse(body.byteInputStream(), -1L)
            assertEquals(expected, report.profiles)
            assertTrue(report.skipped.isEmpty())
            val local = readProfileDocument(body.byteInputStream())
            assertEquals(kind, local.kind)
            assertEquals(expected, local.batch.profiles)
            assertTrue(local.batch.sources.isEmpty())
        }
    }

    @Test fun trojanJsonPreservesSupplementaryCharactersAndRejectsUnpairedSurrogates() {
        val valid = trojan.replace("demo-value", "demo🚀")
        val profile = parseSubscriptionReport(group(valid)).profiles.single()
        val restored = checkNotNull(Vless.parseStoredLine(profile.subscriptionLink()))
        assertEquals(profile, restored)
        assertTrue(restored.config("192.0.2.1").contains("demo🚀"))
        val invalid = trojan.replace("demo-value", "demo\\uD83D")
        val report = parseSubscriptionReport(group(invalid, valid))
        assertEquals(listOf(profile), report.profiles)
        assertEquals(1, report.skipped.single().line)
    }

    @Test fun encryptedCatalogReopensWithBothProfilesAndTheSameConnectionSettings() {
        val expected = parseSubscriptionReport(group(vmess, trojan)).profiles
        assertEquals(2, expected.size)
        val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
        fun reopen() = SubscriptionFile(File(folder.root, "catalog"), { key }) { from, to ->
            Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        val catalog = SubscriptionCatalog(listOf(SubscriptionState("", expected, timestamp = 1L)))
        reopen().saveCatalog(catalog)
        val restored = reopen().readCatalog()
        assertEquals(catalog, restored)
        for ((before, after) in expected.zip(restored.entries.single().profiles)) {
            assertEquals(before, Vless.parseStoredLine(after.subscriptionLink()))
            assertEquals(before.config("192.0.2.1"), after.config("192.0.2.1"))
        }
    }

    @Test fun malformedOrUnsafeRelaysDoNotDiscardValidNeighbors() {
        val valid = vless(1)
        for (invalid in listOf(
            vmess.replace("\"alterId\":0", "\"alterId\":1"),
            vmess.replace("\"auto\"", "\"none\""),
            vmess.replace(id, "invalid"),
            vmess.replace("\"headers\":{}", "\"headers\":{\"X-Unknown\":\"value\"}"),
            trojan.replace("demo-value", ""),
            trojan.replace("\"tls\"", "\"none\""),
            trojan.replace("false", "true"),
            singVmess.replace("\"alter_id\":0", "\"alter_id\":1"),
            singVmess.replace("\"ws\"", "\"unsupported\""),
            singTrojan.replace("true", "false"),
            singTrojan.replace("false", "true"),
        )) {
            val report = parseSubscriptionReport(group(invalid, valid))
            assertEquals(2, report.total)
            assertEquals(listOf("v1.example"), report.profiles.map { it.host })
            assertEquals(1, report.skipped.single().line)
        }
    }

    @Test fun clashRejectsLegacyAlterIdUnsupportedWebSocketOptionsAndInsecureTls() {
        for ((body, survivor) in listOf(
            clash.replace("alterId: 0", "alterId: 1") to "tr.example",
            clash.replace("path: /feed", "path: /feed, unsupported: true") to "tr.example",
            clash.replace("skip-cert-verify: false", "skip-cert-verify: true") to "vm.example",
        )) {
            val report = parseSubscriptionReport(body)
            assertEquals(listOf(survivor), report.profiles.map { it.host })
            assertEquals(1, report.skipped.size)
        }
    }
}

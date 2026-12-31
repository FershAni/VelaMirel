package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import java.net.URLEncoder
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.KeyGenerator
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class MixedProtocolCatalogTest {
    @Test fun standaloneJsonCannotSaveAnAuthorityThatCannotBeReopened() {
        val raw = """{"outbounds":[
            {"type":"shadowsocks","server":"edge.123abc","server_port":443,"method":"aes-128-gcm","password":"fixture"},
            {"type":"hysteria2","server":"edge.123abc","server_port":443,"password":"fixture","tls":{"enabled":true}}
        ]}"""
        val report = parseSubscriptionReport(raw)
        assertEquals(mapOf(ImportReason.MALFORMED to 2), report.counts)
        assertEquals(0, report.accepted)
    }

    @get:Rule val folder = TemporaryFolder()
    private val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private val catalog get() = File(folder.root, "catalog")
    private var now = 1_800_000_000_000L
    private val source = "https://feed.example/catalog-sample"
    private val id = "00000000-0000-4000-8000-000000000001"
    private val plain = "vless://$id@node.example:443?security=tls"
    private val mask = """{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"0-1","maxSplit":8}}]}"""
    private val masked = "$plain&fm=" + URLEncoder.encode(mask, "UTF-8")
    private val hy = "hy2://sample%3Asecret@hy.example:443?sni=hy-sni.example"
    private fun ss(password: String) =
        "ss://" + Base64.UrlSafe.encode("aes-128-gcm:$password".encodeToByteArray()) + "@ss.example:443"

    private val mixed = listOf(ss("ss-sample"), hy, plain, masked)
    private var feed = mixed.joinToString("\n")

    private fun reopen() = SubscriptionStore(
        file = SubscriptionFile(catalog, { key }) { from, to ->
            Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        },
        ensure = { false }, cancel = {}, now = { now }, pause = {},
        fetch = {
            val bytes = feed.encodeToByteArray()
            SubscriptionHttp.readResponse(bytes.inputStream(), bytes.size.toLong())
        },
    )

    private fun SubscriptionStore.accept(text: String): ManagerNotice {
        val doc = readProfileDocument(text.byteInputStream())
        return importTxt(doc.batch, doc.report, overview().plan(doc.batch), doc.textReasons)
    }

    private fun Profile.outbound(ip: String): JsonObject {
        val config = JsonParser.parseString(config(ip)).asJsonObject
        val outbound = config.getAsJsonArray("outbounds").single().asJsonObject
        val settings = outbound.getAsJsonObject("settings")
        assertEquals(ip, settings["address"].asString)
        assertEquals(443, settings["port"].asInt)
        return outbound
    }

    @Test fun encryptedMixedCatalogKeepsDistinctSettingsAndBuildsPinnedOutboundsAfterReopen() {
        val variants = listOf(ss("ss-second"), hy.replace("hy-sni", "other-sni"))
        val lines = mixed + variants + mixed.map { "$it#duplicate-label" }
        val notice = reopen().accept(Base64.encode(lines.joinToString("\n").encodeToByteArray()))
        assertEquals(6, notice.added)
        assertEquals(4, notice.duplicates)
        assertEquals(0, notice.skipped)
        val snapshot = reopen().activeSnapshot()
        val profiles = snapshot.groups.single()
        assertEquals(6, profiles.distinct().size)
        val search = CandidateSearch(snapshot.groups, generation = 1, restricted = false)
        assertEquals(profiles, List(profiles.size) { checkNotNull(search.next()) })
        assertNull(search.next())
        for (ip in listOf("192.0.2.1", "2001:db8::1")) {
            val out = profiles.map { it.outbound(ip) }
            for ((index, password) in listOf(0 to "ss-sample", 4 to "ss-second")) {
                assertEquals("shadowsocks", out[index]["protocol"].asString)
                val settings = out[index].getAsJsonObject("settings")
                assertEquals("aes-128-gcm", settings["method"].asString)
                assertEquals(password, settings["password"].asString)
            }
            for ((index, sni) in listOf(1 to "hy-sni.example", 5 to "other-sni.example")) {
                assertEquals("hysteria", out[index]["protocol"].asString)
                val stream = out[index].getAsJsonObject("streamSettings")
                assertEquals("tls", stream["security"].asString)
                val tls = stream.getAsJsonObject("tlsSettings")
                assertEquals(sni, tls["serverName"].asString)
                assertFalse(tls.get("allowInsecure")?.asBoolean == true)
                val transport = stream.getAsJsonObject("hysteriaSettings")
                assertEquals(2, transport["version"].asInt)
                assertEquals("sample:secret", transport["auth"].asString)
            }
            assertFalse(out[2].getAsJsonObject("streamSettings").has("finalmask"))
            assertEquals(JsonParser.parseString(mask), out[3].getAsJsonObject("streamSettings")["finalmask"])
        }
        val diagnostics = "$notice $snapshot $profiles"
        val encrypted = catalog.readBytes().toString(Charsets.ISO_8859_1)
        for (marker in listOf(id, ".example", "ss-sample", "sample:secret", "sample%3Asecret", "duplicate-label")) {
            assertFalse(marker in diagnostics)
            assertFalse(marker in encrypted)
        }
    }

    @Test fun allRejectedRefreshPreservesMixedProfilesAndConfirmationUntilCredentialsChange() {
        val store = reopen()
        assertEquals(4, store.accept(source).added)
        val snapshot = store.activeSnapshot()
        val selected = snapshot.groups.single().single { it.security == "shadowsocks" }
        assertTrue(store.confirm(selected, snapshot.revision))
        val updated = store.overview().sources.single().updated
        now += 1_000
        feed = listOf(ss("ss-sample") + "?plugin=unknown", "$hy&insecure=1", "$masked&fm=%7B%7D").joinToString("\n")
        val rejected = store.refresh()
        assertEquals(1, rejected.failed)
        assertEquals(3, rejected.skipped)
        assertEquals(3, rejected.reasons.values.sum())
        assertFalse("catalog-sample" in rejected.toString())
        val restored = reopen()
        assertEquals(updated, restored.overview().sources.single().updated)
        val retained = restored.activeSnapshot()
        assertEquals(snapshot.groups, retained.groups)
        assertEquals(selected, retained.verified.single().profile)

        now += 1_000
        feed = (listOf(ss("ss-rotated")) + mixed.drop(1)).joinToString("\n")
        val recovered = restored.refresh()
        assertEquals(1, recovered.refreshed)
        assertEquals(1, recovered.added)
        assertTrue(recovered.reasons.isEmpty())
        val current = reopen().activeSnapshot()
        assertTrue(current.verified.isEmpty())
        val profiles = current.groups.single()
        assertEquals(4, profiles.size)
        assertFalse(selected in profiles)
        assertEquals("ss-rotated", profiles.first().outbound("192.0.2.1").getAsJsonObject("settings")["password"].asString)
    }
}

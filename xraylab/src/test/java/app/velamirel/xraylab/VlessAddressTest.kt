package app.velamirel.xraylab

import com.google.gson.JsonParser
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class VlessAddressTest {
    @get:Rule val folder = TemporaryFolder()
    private val id = "00000000-0000-4000-8000-000000000001"
    private fun link(host: String) = "vless://$id@$host:443?security=tls"
    private fun outbound(host: String) = """
        {"protocol":"vless","settings":{"address":"$host","port":443,"id":"$id"},
         "streamSettings":{"security":"tls","tlsSettings":{"serverName":"front.example"}}}
    """.trimIndent()

    @Test fun allNewImportPathsRejectLocalServerNamesBeforeReplacement() {
        val local = listOf(
            "router", "localhost", "box.LOCAL", "box.localhost", "box.lan", "box.internal",
            "box.localdomain", "gateway.home", "home.arpa", "box.home.arpa",
        )
        val raw = local.joinToString("\n") { link(it) }
        val json = """{"outbounds":[${local.joinToString(",") { outbound(it) }}]}"""
        for (text in listOf(raw, Base64.Default.encode(raw.encodeToByteArray()), json)) {
            val report = parseSubscriptionReport(text)
            assertEquals(local.size, report.counts[ImportReason.UNSAFE])
            assertTrue(report.profiles.isEmpty())
            val original = SubscriptionState("https://list.example/a", Vless.parse(link("edge.example")), 1)
            val after = original.refreshed(RefreshResult(report, 3), 2)
            assertEquals(original.profiles, after.profiles)
            assertEquals(original.timestamp, after.timestamp)
        }
        assertEquals(local.size, readTxtImport(raw.byteInputStream()).skipped)
        assertEquals("box.local.example", Vless.parse(link("box.local.example")).single().host)
    }

    @Test fun equivalentIpv6SpellingsMergeButDifferentTlsNamesStaySeparate() {
        val short = "2606:4700:4700::1111"
        val full = "2606:4700:4700:0000:0000:0000:0000:1111"
        val first = link("[$short]")
        val second = link("[$full]")
        val links = listOf(first, second, "$first&sni=front.example", "$second&sni=front.example")
        val report = parseSubscriptionReport(links.joinToString("\n"))
        assertEquals(2, report.counts[ImportReason.DUPLICATE])
        assertEquals(listOf(short, short), report.profiles.map { it.host })
        assertEquals(report.profiles, Vless.parse(Vless.compact(report.profiles)))
        val json = """{"outbounds":[${outbound(short)},${outbound(full)}]}"""
        assertEquals(listOf(report.profiles.last()), Vless.parse(json))
        val names = report.profiles.map { profile ->
            val root = JsonParser.parseString(profile.config(short)).asJsonObject
            val outbound = root["outbounds"].asJsonArray.single().asJsonObject
            outbound["streamSettings"].asJsonObject["tlsSettings"].asJsonObject["serverName"].asString
        }
        assertEquals(listOf(short, "front.example"), names)
        assertNull(Vless.parseLine("$first&sni=2606:4700:4700::2222"))
        assertNull(Vless.parseLine(link("[::1]")))
        assertNull(Vless.parseStoredLine(link("[::1]")))
    }

    @Test fun explicitIpv6TlsIdentityMustMatchTheEndpointInAnySpelling() {
        val compact = "2606:4700:4700::1111"
        val expanded = "2606:4700:4700:0:0:0:0:1111"
        val a = link("[$compact]")
        val b = link("[$expanded]")
        val expected = Vless.parse(a).single()
        for (candidate in listOf("$a&sni=$expanded", "$b&sni=$compact", "$b&sni=$expanded")) {
            assertEquals(expected, Vless.parseLine(candidate))
            assertEquals(expected, Vless.parseStoredLine(candidate))
        }
        val json = """{"outbounds":[${outbound(compact).replace("front.example", expanded)}]}"""
        assertEquals(expected, Vless.parse(json).single())
        assertEquals(expected, Vless.parseStoredLine(expected.subscriptionLink()))
        assertNull(Vless.parseLine("$a&sni=2606:4700:4700:0:0:0:0:2222"))
        assertNull(Vless.parseLine("$b&sni=::1"))
        assertNull(Vless.parseLine("$a&sni=:::"))
        assertNull(Vless.parseLine(link("edge.example") + "&sni=" + compact))
    }

    @Test fun preFilterLocalOnlySnapshotStillOpensBeforeAndAfterMigration() {
        val old = link("old.local")
        assertNull(Vless.parseLine(old))
        val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
        val file = File(folder.root, "catalog")
        val data = ByteArrayOutputStream()
        DataOutputStream(data).use {
            it.writeLong(123)
            it.writeUTF("")
            it.writeBytes("#verified-v1:0:456\n$old")
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        file.writeBytes(cipher.iv + cipher.doFinal(data.toByteArray()))
        fun reopen() = SubscriptionFile(file, { key }) { from, to ->
            Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        val migrated = reopen().readCatalog()
        val entry = migrated.entries.single()
        assertEquals("old.local", entry.profiles.single().host)
        assertEquals(ConfirmedProfile(entry.profiles.single(), 456), entry.success)
        reopen().saveCatalog(migrated)
        assertEquals(migrated, reopen().readCatalog())
    }

    @Test fun singleCompressedZeroInOldFullLengthAddressCanStillBeRead() {
        val prefix = link("[2606:4700:1:2::3:4:5]") + "&type=ws&path=%2F"
        val old = prefix.padEnd(Vless.MAX_LINK - 1, 'a')
        val restored = checkNotNull(Vless.parseStoredLine(old))
        assertTrue(restored.subscriptionLink().length < Vless.MAX_LINK)
        assertEquals(restored, Vless.parseStoredLine(restored.subscriptionLink()))
    }
}

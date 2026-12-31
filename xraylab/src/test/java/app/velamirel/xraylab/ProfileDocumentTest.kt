package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.IOException
import java.util.zip.GZIPOutputStream
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Exercise format selection before any store, scheduler or HTTP client is involved. */
class ProfileDocumentTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val link = "vless://$id@node.example:443?security=tls"
    private val source = "https://feed.example/list?label=%23test+value"
    private val xray = """{"protocol":"vless","settings":{"address":"node.example","port":443,"id":"$id"},
        "streamSettings":{"security":"tls"}}"""
    private val sing = """{"type":"vless","server":"node.example","server_port":443,"uuid":"$id",
        "tls":{"enabled":true}}"""

    private fun group(outbound: String) = """{"outbounds":[$outbound]}"""
    private fun read(text: String, extension: String = "") = readProfileDocument(text.byteInputStream(), extension)

    @Test fun oversizedPasteNeverLeavesAnEarlierSubscriptionReadyForImport() {
        var draft = ImportDraft.from(source)
        assertTrue(draft.canRead)
        draft = ImportDraft.from("a".repeat(MAX_PASTE + 1))
        assertTrue(draft.tooLong)
        assertTrue(draft.text.isEmpty())
        assertFalse(draft.canRead)
        assertFalse(ImportDraft.from("   ").canRead)
        assertTrue(ImportDraft.from("a".repeat(MAX_PASTE)).canRead)
    }

    @Test fun unknownJsonIsNotMisrepresentedAsASupportedProfile() {
        for (text in listOf("""{"hello":1}""", """{"type":"music"}""", "[]")) {
            assertEquals(DocumentKind.UNKNOWN, read(text).kind)
            assertTrue(read(text).batch.profiles.isEmpty())
        }
    }

    @Test fun groupOrderDoesNotApplyStandaloneLimitsToUnusedMetadata() {
        val metadata = List(1200) { "0" }.joinToString(",")
        val left = """{"settings":[$metadata],"outbounds":[$xray]}"""
        val right = """{"outbounds":[$xray],"settings":[$metadata]}"""
        assertEquals(Vless.parse(link), read(left).batch.profiles)
        assertEquals(read(right).batch.profiles, read(left).batch.profiles)
        assertThrows(IOException::class.java) { read("""{"settings":[$metadata],"protocol":"vless"}""") }
    }

    private fun checkRedacted(result: ProfileDocument) {
        for (detail in listOf(id, "node.example", "feed.example", "test-placeholder", "%23test")) {
            assertFalse(result.toString().contains(detail))
            assertFalse(result.batch.toString().contains(detail))
        }
    }

    @Test fun ordinaryAndMixedTxtUseTheSameCanonicalProfilesAndSources() {
        val direct = read(link)
        assertEquals(Vless.parse(link), direct.batch.profiles)
        assertEquals(listOf(source), read("$source#name").batch.sources)
        val text = "\uFEFF# comment\r\n$link#one\r$link#two\n$source#name\n" +
            "happ://add/$source#again\nhapp://crypt5/test-placeholder\nunsupported://other"
        val result = read(text, "txt")
        assertEquals(direct.batch.profiles, result.batch.profiles)
        assertEquals(listOf(source), result.batch.sources)
        assertEquals(2, result.batch.duplicates)
        assertEquals(1, result.batch.skipped)
        assertEquals(1, result.batch.happ)
        checkRedacted(result)
    }

    @Test fun publicHappLinkOnlyOffersAnOrdinaryHttpsSubscription() {
        val result = read("happ://add/$source#display")
        assertEquals(DocumentKind.HAPP, result.kind)
        assertEquals(listOf(source), result.batch.sources)
        assertTrue(result.batch.profiles.isEmpty())
        assertEquals(0, result.batch.happ)
        checkRedacted(result)
        val blocked = read("happ://crypt5/test-placeholder")
        assertEquals(DocumentKind.HAPP_CRYPT, blocked.kind)
        assertEquals(1, blocked.batch.happ)
        assertTrue(blocked.batch.sources.isEmpty())
        assertTrue(blocked.batch.profiles.isEmpty())
        checkRedacted(blocked)
    }

    @Test fun supportsBareOutboundsGroupsAndListsWithoutImportingGlobalOptions() {
        for ((entry, kind) in listOf(xray to DocumentKind.XRAY_JSON, sing to DocumentKind.SING_BOX_JSON)) {
            val config = """{"dns":{"url":"$source"},"outbounds":[$entry]}"""
            for (json in listOf(entry, config, "[$config]")) {
                val result = read("\uFEFF  $json", "txt")
                assertEquals(kind, result.kind)
                assertTrue(result.report?.json == true)
                assertEquals(Vless.parse(link), result.batch.profiles)
                assertTrue(result.batch.sources.isEmpty())
                checkRedacted(result)
            }
        }
    }

    @Test fun bothBase64AlphabetsCarryLinksSubscriptionsAndJson() {
        for (codec in listOf(Base64.Default, Base64.UrlSafe)) {
            val text = "$link#???\n$source#???"
            val data = codec.encode(text.encodeToByteArray()).trimEnd('=').chunked(19).joinToString("\r\n")
            val result = read(data, "txt")
            assertEquals(DocumentKind.BASE64, result.kind)
            assertEquals(Vless.parse(link), result.batch.profiles)
            assertEquals(listOf(source), result.batch.sources)
            checkRedacted(result)
            for (entry in listOf(sing, xray)) {
                val encoded = codec.encode(group(entry).encodeToByteArray()).trimEnd('=')
                assertEquals(Vless.parse(link), read(encoded).batch.profiles)
            }
        }
    }

    @Test fun decodingStopsAfterOneLayerAndRejectsNestedOrLocalTargets() {
        val encoded = Base64.Default.encode(source.encodeToByteArray())
        val inputs = listOf(
            Base64.Default.encode(encoded.encodeToByteArray()),
            "happ://add/happ://add/$source",
            "happ://add/http://feed.example/list",
            "happ://add/https://127.0.0.1/list",
            "happ://add/https://router.local/list",
        )
        for (text in inputs) {
            val result = read(text)
            assertTrue(result.batch.sources.isEmpty())
            assertTrue(result.batch.profiles.isEmpty())
        }
    }

    @Test fun openVpnIsMetadataOnlyEvenWithLinksInsideAnInlineBlock() {
        val data = "client\ndev tun\nproto udp\nremote node.example 1194\n<ca>\n$source\n$link\n</ca>\n"
        for (extension in listOf("ovpn", "txt")) {
            val result = read(data, extension)
            assertEquals(DocumentKind.OPEN_VPN, result.kind)
            assertEquals(OpenVpnPreview(1, "UDP", needsFiles = false, credentials = false), result.openVpn)
            assertTrue(result.batch.sources.isEmpty())
            assertTrue(result.batch.profiles.isEmpty())
            checkRedacted(result)
        }
    }

    private fun remoteProfile(json: String): ByteArray {
        val output = ByteArrayOutputStream()
        output.write(byteArrayOf(3, 1))
        DataOutputStream(GZIPOutputStream(output)).use { record ->
            fun field(value: String) {
                val bytes = value.encodeToByteArray()
                var size = bytes.size
                while (size >= 128) {
                    record.writeByte((size and 127) or 128)
                    size = size ushr 7
                }
                record.writeByte(size)
                record.write(bytes)
            }
            field("test-placeholder")
            record.writeInt(2)
            field(json)
            field(source)
            record.writeBoolean(true)
            record.writeInt(60)
            record.writeLong(0)
        }
        return output.toByteArray()
    }

    @Test fun singBoxContainerUsesEmbeddedDataOnlyAndNeverSchedulesItsRemotePath() {
        val bytes = remoteProfile(group(sing))
        for (extension in listOf("", "bpf")) {
            val result = readProfileDocument(bytes.inputStream(), extension)
            assertEquals(DocumentKind.SING_BOX_BPF, result.kind)
            assertTrue(result.batch.sources.isEmpty())
            assertEquals(Vless.parse(link), result.batch.profiles)
            checkRedacted(result)
        }
        val empty = readProfileDocument(remoteProfile("").inputStream(), "bpf")
        assertEquals(DocumentKind.SING_BOX_BPF, empty.kind)
        assertTrue(empty.batch.sources.isEmpty())
        assertTrue(empty.batch.profiles.isEmpty())
        assertNull(empty.report)
    }

    private class TrackedInput(bytes: ByteArray) : ByteArrayInputStream(bytes) {
        var closed = false
        override fun close() {
            closed = true
            super.close()
        }
    }

    private fun malformed(bytes: ByteArray, extension: String) {
        val stream = TrackedInput(bytes)
        val error = assertThrows(IOException::class.java) { readProfileDocument(stream, extension) }
        assertTrue(stream.closed)
        assertFalse(error.toString().contains(id))
        assertFalse(error.toString().contains("feed.example"))
    }

    @Test fun damagedFilesNeverFallThroughToEmbeddedSubscriptionLines() {
        malformed("$link\n".encodeToByteArray() + 0xff.toByte(), "txt")
        malformed((group(xray) + "\n$source").encodeToByteArray(), "txt")
        malformed("client\ndev tun\n$source".encodeToByteArray(), "ovpn")
        malformed(remoteProfile("{\n$source"), "bpf")
        malformed(remoteProfile(group(sing)).dropLast(1).toByteArray(), "bpf")
    }

    @Test fun sizeBoundIsInclusiveAndAlwaysClosesTheInput() {
        val limit = 8 * 1024 * 1024
        val bytes = ByteArray(limit) { if (it % 1024 == 0) 10.toByte() else 32.toByte() }
        "$link\n".encodeToByteArray().copyInto(bytes)
        val stream = TrackedInput(bytes)
        assertEquals(Vless.parse(link), readProfileDocument(stream, "txt").batch.profiles)
        assertTrue(stream.closed)
        malformed(bytes + 32.toByte(), "txt")
    }
}

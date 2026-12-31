package app.velamirel.xraylab

import java.io.IOException
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Test

class FinderPreviewTest {
    private val now = 1_800_000_000_500L
    private val url = "https://raw.githubusercontent.com/example-owner/project/main/files/sub.txt"
    private val link = FinderLink("files/sub.txt", url)

    @Test fun fileNotFoundAndUnsupportedContentAreNotConnectivityErrors() {
        fun refused(code: Int, type: String, data: String): RefreshRefused = assertThrows(RefreshRefused::class.java) {
            Response.Builder().request(SubscriptionHttp.request(url, null, now))
                .protocol(Protocol.HTTP_1_1).code(code).message("private-marker")
                .header("Content-Type", type).body(data.toResponseBody()).build()
                .use { SubscriptionHttp.accept(it, null, now) }
        }
        val missing = refused(404, "text/html", "not a profile")
        assertEquals(FinderError.MISSING, missing.finderError(FinderWork.PREVIEW))
        assertEquals(FinderError.MISSING, missing.finderError(FinderWork.LINKS))
        assertEquals(FinderError.FORMAT, refused(200, "text/html", "unknown").finderError(FinderWork.PREVIEW))
        assertEquals(FinderError.FORMAT, refused(200, "application/json", "{").finderError(FinderWork.PREVIEW))
        assertEquals(FinderError.UNAVAILABLE, refused(503, "text/plain", "").finderError(FinderWork.PREVIEW))
        assertEquals(FinderError.UNAVAILABLE, IOException("HTTP 404").finderError(FinderWork.PREVIEW))
        assertEquals(FinderError.LIMIT, FinderException(FinderError.LIMIT).finderError(FinderWork.SEARCH))
    }

    private fun profile(index: Int) = requireNotNull(Vless.parseStoredLine(
        "vless://00000000-0000-4000-8000-000000000001@edge-$index.example:443?security=tls",
    ))

    private fun report(profiles: List<Profile>) =
        ImportReport(profiles, profiles.size, emptyList(), emptyMap(), truncated = false)

    private fun preview(
        report: ImportReport,
        metadata: FeedMetadata = FeedMetadata(),
        entries: List<SubscriptionState> = emptyList(),
        source: FinderLink = link,
    ) = buildFinderPreview(
        SubscriptionOverview(SubscriptionCatalog(entries), now), source, FeedResponse(report, metadata), now,
    )

    @Test fun onlyAnUnmodifiedPublicationIsAcceptedAtBothBoundaries() {
        assertEquals(url, finderSource(url))
        val valid = report(listOf(profile(1)))
        for (invalid in listOf(
            url.replace("https:", "http:"),
            url.replace(".com/", ".com.example/"),
            url.replace(".com/", ".com:8443/"),
            "$url#label",
            "$url?download=1",
        )) {
            assertEquals(FinderError.INVALID, assertThrows(FinderException::class.java) {
                finderSource(invalid)
            }.reason)
            assertEquals(FinderError.INVALID, assertThrows(FinderException::class.java) {
                preview(valid, source = link.copy(url = invalid))
            }.reason)
        }
    }

    @Test fun explicitRawReferenceSurvivesPreviewAndDuplicateDetection() {
        val raw = "https://raw.githubusercontent.com/ORG/PROJ/refs/heads/main/sub.auto"
        val item = FinderLink("sub.auto", raw)
        val node = profile(1)
        val feed = report(listOf(node))
        assertEquals(raw, finderSource(raw))
        val result = preview(feed, source = item)
        assertEquals(listOf(raw), result.document.batch.sources)
        assertEquals(1, result.capacity.newSources)
        val known = preview(feed, source = item, entries = listOf(SubscriptionState(raw, listOf(node), now)))
        assertEquals(ImportCapacity(0, emptyList(), 0, 1), known.capacity)
    }

    @Test fun pastedGithubDownloadAndBlobLinksConvergeBeforeConfirmationEvenInWrappers() {
        for (reference in listOf("main", "refs/heads/main")) {
            val path = "$reference/lists/sub.auto"
            val raw = "https://raw.githubusercontent.com/ORG/PROJ/$path"
            val blob = "https://github.com/ORG/PROJ/blob/$path"
            val download = "https://github.com/ORG/PROJ/raw/$path"
            val forms = listOf(blob, download, raw, "happ://add/$blob", "hiddify://import/$download")
            val batch = readProfileDocument(forms.joinToString("\n").byteInputStream()).batch
            assertEquals(listOf(raw), batch.sources)
            assertEquals(forms.size - 1, batch.duplicates)
            assertEquals(0, batch.skipped)
        }
    }

    @Test fun pastedSignedUrlsRetainExactOriginQueryAndEscapes() {
        val query = "?field=%23x+%2F&field=two%20words&sig=abc%3D"
        val inputs = listOf(
            "https://github.com/ORG/PROJ/blob/main/sub.auto$query",
            "https://github.com/ORG/PROJ/raw/main/sub.auto$query",
            "https://raw.githubusercontent.com/ORG/PROJ/refs/heads/main/sub.auto$query",
            "https://mirror.example/ORG/PROJ/blob/main/sub.auto$query",
        )
        for (input in inputs) {
            val batch = readProfileDocument(input.byteInputStream()).batch
            assertEquals(listOf(input), batch.sources)
            assertThrows(FinderException::class.java) { finderSource(input) }
        }
    }

    @Test fun ambiguousGithubPathsNeverBecomeRawDownloadTargets() {
        val blob = "https://github.com/ORG/PROJ/blob/main/"
        val inputs = listOf(
            blob.replace("github.com", "github.com.example") + "sub.auto",
            blob.replace("github.com", "github.com:8443") + "sub.auto",
            blob.replace("/blob/", "/tree/") + "sub.auto",
            "${blob}../sub.auto", "${blob}a/%2e%2e/sub.auto", "${blob}a%2fb/sub.auto",
            "${blob}a//sub.auto", "${blob}credentials/sub.auto", "${blob}sub.exe",
        )
        for (input in inputs) {
            val batch = readProfileDocument(input.byteInputStream()).batch
            assertTrue(input, batch.sources.isEmpty() || batch.sources == listOf(input))
            assertThrows(FinderException::class.java) { finderSource(input) }
        }
    }

    @Test fun eitherExpiryRejectsTheFeedAtTheBoundaryDespiteTheOtherFutureDate() {
        val valid = report(listOf(profile(1))).copy(expiresAtSeconds = now / 1000 + 1)
        val future = FeedMetadata(expiresAt = now + 1)
        assertEquals(1, preview(valid, future).newCount)
        assertEquals(FinderError.INVALID, assertThrows(FinderException::class.java) {
            preview(valid, future.copy(expiresAt = now))
        }.reason)
        assertEquals(FinderError.INVALID, assertThrows(FinderException::class.java) {
            preview(valid.copy(expiresAtSeconds = now / 1000), future)
        }.reason)
    }

    @Test fun noCompatibleProfilesCannotOfferAnImport() {
        val empty = report(emptyList()).copy(total = 1, counts = mapOf(ImportReason.MALFORMED to 1))
        val failure = assertThrows(FinderException::class.java) { preview(empty) }
        assertEquals(FinderError.NO_PROFILES, failure.reason)
        assertEquals(FinderError.FORMAT, failure.finderError(FinderWork.PREVIEW))
        assertEquals(FinderError.NO_PROFILES, failure.finderError(FinderWork.CHECK))
    }

    @Test fun selectedSourceAloneIsSavedAndCatalogOverlapIsNotAFeedDuplicate() {
        val shared = profile(1)
        val fresh = profile(2)
        val local = SubscriptionState("", listOf(shared, profile(3)), now)
        val feed = report(listOf(shared, fresh, shared)).copy(
            total = 12,
            counts = mapOf(
                ImportReason.COMMENT to 1, ImportReason.DUPLICATE to 2, ImportReason.LIMIT to 1,
                ImportReason.MALFORMED to 3, ImportReason.UNSUPPORTED_PROTOCOL to 2,
            ),
            truncated = true,
        )
        val result = preview(feed, entries = listOf(local))
        assertEquals(listOf(shared, fresh), result.profiles)
        assertEquals("VLESS × 2", result.profiles.protocolSummary())
        assertEquals(1, result.newCount)
        assertEquals(3, result.duplicateCount)
        assertEquals(5, result.skipped)
        assertTrue(result.truncated)
        assertEquals(DocumentKind.TEXT, result.document.kind)
        assertEquals(listOf(url), result.document.batch.sources)
        assertTrue(result.document.batch.profiles.isEmpty())
        assertEquals(ImportCapacity(0, listOf(0), 0, 0), result.capacity)
    }

    @Test fun knownSourceAndFullCatalogHaveDifferentImportPlans() {
        val shared = profile(1)
        val feed = report(listOf(shared, profile(2)))
        val known = preview(feed, entries = listOf(SubscriptionState(url, listOf(shared), now)))
        assertEquals(ImportCapacity(0, emptyList(), 0, 1), known.capacity)
        assertEquals(1, known.newCount)
        val full = List(MAX_SOURCES) { i ->
            SubscriptionState("https://feed-$i.example/list", listOf(shared), now, id = "feed-$i")
        }
        val blocked = preview(feed, entries = full)
        assertEquals(ImportCapacity(0, emptyList(), 1, 0), blocked.capacity)
        assertEquals(1, blocked.newCount)
    }

    @Test fun onlyUniqueProfilesBeyondTheLimitTruncateThePreview() {
        val atLimit = List(Vless.MAX_PROFILES, ::profile)
        val exact = preview(report(atLimit + atLimit.first()))
        assertFalse(exact.truncated)
        assertEquals(1, exact.duplicateCount)
        val overflow = preview(report(atLimit + profile(Vless.MAX_PROFILES)))
        assertTrue(overflow.truncated)
        assertEquals(atLimit, overflow.profiles)
        assertEquals(Vless.MAX_PROFILES, overflow.newCount)
        assertEquals(0, overflow.skipped)
    }
}

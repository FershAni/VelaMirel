package app.velamirel.client.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class VelaAppUpdaterTest {
    private val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "universal")

    private fun releaseJson(title: String, version: String): String {
        val assets = (abis.map { "Vela-Mirel-$version-$it.apk" } + "SHA256SUMS.txt").joinToString {
            """{"name":"$it","browser_download_url":"https://github.com/FershAni/VelaMirel/releases/download/v$version/$it"}"""
        }
        return """{"tag_name":"v$version","name":"$title","body":"Fix notes","assets":[$assets]}"""
    }

    @Test
    fun fixReleasesOfferMatchingApkAndChecksumsToPreviousVersion() {
        assertFixUpgrade("1.1.1", "1.1.2")
        assertFixUpgrade("1.1.2", "1.1.3")
        assertFixUpgrade("1.1.3", "1.1.4")
        assertFixUpgrade("1.1.4", "1.1.5")
    }

    private fun assertFixUpgrade(installed: String, published: String) {
        val json = releaseJson("[FIX] Vela Mirel $published", published)
        val download = "https://github.com/FershAni/VelaMirel/releases/download/v$published"
        for (abi in abis) {
            val result = VelaAppUpdater.evaluateLatestRelease(json, installed, listOf(abi))
            val info = (result as AppUpdateState.Available).info
            assertEquals("v$published", info.tagName)
            assertEquals(published, info.version)
            assertEquals(UpdateKind.FIX, info.kind)
            val apk = "Vela-Mirel-$published-$abi.apk"
            assertEquals(apk, info.apkAsset.name)
            assertEquals("$download/$apk", info.apkAsset.downloadUrl)
            assertEquals("SHA256SUMS.txt", info.sha256SumsAsset?.name)
            assertEquals("$download/SHA256SUMS.txt", info.sha256SumsAsset?.downloadUrl)
        }
    }

    @Test
    fun releaseKindDoesNotChangeTheNumericUpgradePath() {
        fun release(title: String, version: String = "1.1.1", abi: String = "arm64-v8a"): UpdateReleaseInfo {
            val json = releaseJson(title, version)
            return (VelaAppUpdater.evaluateLatestRelease(json, "1.1.0", listOf(abi)) as AppUpdateState.Available).info
        }
        for (abi in abis) {
            val info = release("[FIX] Vela Mirel", abi = abi)
            assertEquals("Vela-Mirel-1.1.1-$abi.apk", info.apkAsset.name)
            assertEquals("SHA256SUMS.txt", info.sha256SumsAsset?.name)
            assertEquals("Fix notes", info.releaseNotes)
            assertEquals(UpdateKind.FIX, info.kind)
        }
        assertEquals(UpdateKind.HOTFIX, release(" [hotfix] Vela Mirel").kind)
        assertEquals(UpdateKind.MAIN, release("[MAIN] Vela Mirel").kind)
        assertEquals(UpdateKind.FIX, release("").kind)
        assertEquals(UpdateKind.MAIN, release("Vela Mirel", "1.2.0").kind)
        assertEquals(UpdateKind.FIX, release("[FIX] Vela Mirel", "1.2.0").kind)
    }

    @Test
    fun recheckRejectsChangedOrMissingFileBeforeArchiveParsing() {
        val file = File.createTempFile("update", ".apk")
        val hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        try {
            assertEquals("invalid_apk", VelaAppUpdater.recheckFile(file, hash) { error("empty") })
            file.writeText("abc")
            assertNull(VelaAppUpdater.recheckFile(file, hash) { null })
            assertEquals("signature_failed", VelaAppUpdater.recheckFile(file, hash) { "signature_failed" })
            file.writeText("xyz")
            assertEquals("sha256_mismatch", VelaAppUpdater.recheckFile(file, hash) { error("changed") })
        } finally {
            file.delete()
        }
        assertEquals("invalid_apk", VelaAppUpdater.recheckFile(file, hash) { error("missing") })
    }

    @Test
    fun versionComparisonHandlesSemverAndPrefixes() {
        assertTrue(VelaAppUpdater.isNewerVersion("v1.0.1", "1.0.0"))
        assertTrue(VelaAppUpdater.isNewerVersion("1.10.0", "1.2.9"))
        assertFalse(VelaAppUpdater.isNewerVersion("1.0.0", "1.0.0"))
        assertFalse(VelaAppUpdater.isNewerVersion("v1.0.0", "1.0.1"))
        assertFalse(VelaAppUpdater.isNewerVersion("invalid", "1.0.0"))
    }

    @Test
    fun selectBestApkAssetMatchesAbiWithoutX86CollisionAndFallsBackToUniversal() {
        val assets = listOf(
            ReleaseAsset("velamirel-1.0.1-x86_64-release.apk", "https://github.com/a", 10L),
            ReleaseAsset("velamirel-1.0.1-arm64-v8a-release.apk", "https://github.com/b", 12L),
            ReleaseAsset("velamirel-1.0.1-universal-release.apk", "https://github.com/c", 20L),
        )
        assertEquals(
            "velamirel-1.0.1-arm64-v8a-release.apk",
            VelaAppUpdater.selectBestApkAsset(assets, listOf("arm64-v8a", "armeabi-v7a"))?.name,
        )
        assertEquals(
            "velamirel-1.0.1-x86_64-release.apk",
            VelaAppUpdater.selectBestApkAsset(assets, listOf("x86_64", "x86"))?.name,
        )
        assertEquals(
            "velamirel-1.0.1-universal-release.apk",
            VelaAppUpdater.selectBestApkAsset(assets, listOf("x86"))?.name,
        )
        assertNull(
            VelaAppUpdater.selectBestApkAsset(
                listOf(ReleaseAsset("velamirel-1.0.1-x86-64-release.apk", "https://github.com/d", 10L)),
                listOf("x86"),
            )
        )
    }

    @Test
    fun parseSha256SumsHandlesStandardAndBinaryMarkerLines() {
        val sample = """
            0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  velamirel-1.0.1-arm64-v8a-release.apk
            FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210 *dir/velamirel-1.0.1-universal-release.apk
            not-a-valid-line
        """.trimIndent()
        val parsed = VelaAppUpdater.parseSha256Sums(sample)
        assertEquals(2, parsed.size)
        assertEquals(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            parsed["velamirel-1.0.1-arm64-v8a-release.apk"],
        )
        assertEquals(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            parsed["velamirel-1.0.1-universal-release.apk"],
        )
    }

    @Test
    fun releaseCheckDistinguishesNewerInstalledAndPublishedVersions() {
        val validJson = """
            {
              "tag_name": "v1.0.1",
              "draft": false,
              "prerelease": false,
              "html_url": "https://github.com/FershAni/VelaMirel/releases/tag/v1.0.1",
              "body": "AmneziaWG 2.0 + faster YouTube DPI",
              "assets": [
                {
                  "name": "velamirel-1.0.1-arm64-v8a-release.apk",
                  "browser_download_url": "https://github.com/FershAni/VelaMirel/releases/download/v1.0.1/velamirel-1.0.1-arm64-v8a-release.apk",
                  "size": 14500000
                },
                {
                  "name": "SHA256SUMS.txt",
                  "browser_download_url": "https://github.com/FershAni/VelaMirel/releases/download/v1.0.1/SHA256SUMS.txt",
                  "size": 512
                }
              ]
            }
        """.trimIndent()
        val result = VelaAppUpdater.evaluateLatestRelease(validJson, "1.0.0", listOf("arm64-v8a"))
        val info = (result as AppUpdateState.Available).info
        assertEquals("1.0.1", info.version)
        assertEquals("velamirel-1.0.1-arm64-v8a-release.apk", info.apkAsset.name)
        assertNotNull(info.sha256SumsAsset)

        assertEquals(
            AppUpdateState.NoUpdate(publishedVersion = "1.0.1", installedIsNewer = false),
            VelaAppUpdater.evaluateLatestRelease(validJson, "1.0.1", listOf("arm64-v8a")),
        )
        assertEquals(
            AppUpdateState.NoUpdate(publishedVersion = "1.0.0", installedIsNewer = true),
            VelaAppUpdater.evaluateLatestRelease("""{"tag_name":"v1.0.0"}""", "1.0.1", listOf("arm64-v8a")),
        )
        assertEquals(
            AppUpdateState.Error(info = null, code = "no_apk", publishedVersion = "1.0.2"),
            VelaAppUpdater.evaluateLatestRelease("""{"tag_name":"v1.0.2","assets":[]}""", "1.0.1", listOf("arm64-v8a")),
        )
        val untrustedHtml = VelaAppUpdater.evaluateLatestRelease(
            validJson.replace("https://github.com/FershAni/VelaMirel/releases/tag/v1.0.1", "https://evil.example/fake"),
            "1.0.0",
            listOf("arm64-v8a"),
        )
        assertEquals(VelaAppUpdater.GITHUB_RELEASES_URL, (untrustedHtml as AppUpdateState.Available).info.htmlUrl)
    }

    @Test
    fun invalidAndUnpublishedReleasesAreNotReportedAsCurrent() {
        val responses = listOf(
            """{"tag_name":"v1.0.2","prerelease":true}""",
            """{"tag_name":"v1.0.2","draft":true}""",
            """{"tag_name":"v1.0.2-alpha1"}""",
            """{"tag_name":"v1.0.2-rc1"}""",
            """{"tag_name":"latest"}""",
            "malformed",
        )
        for (response in responses) {
            assertEquals(
                AppUpdateState.Error(info = null, code = "check_failed"),
                VelaAppUpdater.evaluateLatestRelease(response, "1.0.1", listOf("arm64-v8a")),
            )
        }
    }
}

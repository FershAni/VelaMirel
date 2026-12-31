package app.velamirel.client.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkSignerCheckTest {
    // Independent public reference from the release README, verified with apksigner.
    private val official = "8f67e48b05478d3fc64cb3a38cf9953bbb45794c38997ecab810f450bce738fb"

    private fun readme(digest: String) = "SHA-256 сертификата официальной сборки\n\n```text\n$digest\n```"

    @Test fun githubOnlyConfirmsAnExactCurrentMatchWithBothReferences() {
        val actual = ApkSignerCheck(listOf(official))
        val other = official.dropLast(1) + "0"
        assertEquals(GitHubSigner.MATCH, actual.compareGitHub(readme(official.uppercase()).replace("\n", "\r\n")))
        assertEquals(GitHubSigner.MISMATCH, actual.compareGitHub(readme(other)))
        assertEquals(GitHubSigner.MISMATCH, ApkSignerCheck(listOf(official, other)).compareGitHub(readme(official)))
        assertEquals(GitHubSigner.CONFLICT, ApkSignerCheck(listOf(other)).compareGitHub(readme(other)))
        assertEquals(GitHubSigner.UNAVAILABLE, ApkSignerCheck(emptyList()).compareGitHub(readme(official)))
    }

    @Test fun githubFailureAndAmbiguousOrMalformedReadmeNeverAccuseTheUser() {
        val actual = ApkSignerCheck(listOf(official))
        val good = readme(official)
        val invalid = listOf(null, "", official, "<html>blocked</html>", good.dropLast(3), "$good\n$good",
            readme("0".repeat(63)), readme("x".repeat(64)), "a".repeat(65536) + "\n$good")
        for (body in invalid) assertEquals(GitHubSigner.UNAVAILABLE, actual.compareGitHub(body))
    }

    @Test fun onlyTheExactOfficialSignerMatches() {
        assertTrue(ApkSignerCheck(listOf(official)).matchesOfficial)
        val different = "0" + official.drop(1)
        assertFalse(ApkSignerCheck(listOf(different)).matchesOfficial)
        assertFalse(ApkSignerCheck(listOf(official, different)).matchesOfficial)
        assertFalse(ApkSignerCheck(listOf(different, official)).matchesOfficial)
        assertFalse(ApkSignerCheck(listOf(official, official)).matchesOfficial)
    }

    @Test fun unavailableOrIncompleteDataCannotPass() {
        for (input in listOf(null, emptyList(), listOf(byteArrayOf()), listOf(byteArrayOf(1), byteArrayOf()))) {
            val check = ApkSignerCheck.fromCertificates(input)
            assertTrue(check.fingerprints.isEmpty())
            assertFalse(check.matchesOfficial)
        }
    }

    @Test fun hashesRawBytesForEachSignerInLowercaseIncludingLeadingZeroes() {
        val result = ApkSignerCheck.fromCertificates(listOf("abc".encodeToByteArray(), byteArrayOf(0)))
        assertEquals(
            listOf(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            ),
            result.fingerprints,
        )
        assertFalse(result.matchesOfficial)
    }
}

package app.velamirel.xraylab

import java.net.URI
import java.net.URLDecoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class FinderGithubTest {
    private val repo = FinderRepo("sample-owner/demo", "release", 17, "2026-03-19", false)
    private val raw = "https://raw.githubusercontent.com/${repo.name}/${repo.branch}/"
    private val blob = "https://github.com/${repo.name}/blob/${repo.branch}/"

    private fun search(query: String, order: FinderOrder): Map<String, String> {
        val searchUrl = FinderGithub.search(query, order)
        val requestUrl = SubscriptionHttp.url(searchUrl).toString()
        assertEquals(searchUrl, requestUrl)
        val uri = URI(requestUrl)
        assertEquals("https://api.github.com/search/repositories", uri.toString().substringBefore('?'))
        val params = uri.rawQuery.split('&').associate {
            it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), "UTF-8")
        }
        assertEquals("20", params["per_page"])
        return params
    }

    @Test fun publicSearchKeepsDefaultScopeAndEncodesUserWordsOnce() {
        val defaults = search("", FinderOrder.RELEVANCE)
        assertEquals("""подписки "белые списки" in:readme archived:false fork:false is:public""", defaults["q"])
        assertFalse("sort" in defaults || "order" in defaults)
        val query = "примеры Test-42_abc"
        for ((order, sort) in listOf(FinderOrder.RECENT to "updated", FinderOrder.STARS to "stars")) {
            val params = search(query, order)
            assertEquals("$query in:name,description,readme archived:false fork:false is:public", params["q"])
            assertEquals(sort, params["sort"])
            assertEquals("desc", params["order"])
        }
    }

    @Test fun addressesAndQueryOperatorsNeverBecomeSearchRequests() {
        for (query in listOf(
            "https://example.invalid/demo", "example.invalid", "192.0.2.1", "demo/file",
            "private:true", "repo:sample-owner/demo", "demo&sort=stars", "x".repeat(81),
            "demo\nsecond", "secret-demo", "0123456789abcdef".repeat(2),
        )) {
            val error = assertThrows(FinderException::class.java) {
                FinderGithub.search(query, FinderOrder.RELEVANCE)
            }
            assertEquals(FinderError.BAD_QUERY, error.reason)
        }
    }

    private fun item(name: String) = """{"full_name":"$name","default_branch":"release",
        "pushed_at":"2026-03-19T12:34:56Z","stargazers_count":17}"""

    @Test fun parseSkipsInvalidItemsDeduplicatesAndCapsValidResults() {
        val valid = item(repo.name)
        val rows = listOf(
            "null", item("bad/name/path"), item("owner/.."),
            item("owner/bad-branch").replace("release", "../other"),
            item("owner/negative").replace(":17", ":-1"),
            item("owner/fraction").replace(":17", ":1.5"),
            item("owner/no-date").replace("2026-03-19T12:34:56Z", "yesterday"),
            item("owner/bad-date").replace("2026-03-19", "2026-02-31"),
            valid, item(repo.name.uppercase()),
        ) + (1..25).map { item("owner/demo-$it") }
        val results = FinderGithub.parse("""{"items":[${rows.joinToString()}]}""")
        assertEquals(listOf(repo.name) + (1..19).map { "owner/demo-$it" }, results.map { it.name })
        val first = results.first()
        assertEquals(repo.branch, first.branch)
        assertEquals(repo.stars, first.stars)
        assertEquals(repo.updated, first.updated)
        assertEquals("https://api.github.com/repos/${repo.name}/readme", FinderGithub.readme(first))
    }

    @Test fun onlyPublicOriginalsAreListedAndMarkersMatchTheProjectOrDescription() {
        val hidden = listOf("private", "archived", "fork").map {
            item("owner/$it").dropLast(1) + ""","$it":true}"""
        }
        val visible = listOf(
            item("owner/white-list"), item("owner/WL"),
            item("owner/example").dropLast(1) + ""","description":"Белые списки"}""",
            item("WL/owl"),
        )
        val rows = FinderGithub.parse("""{"items":[${(hidden + visible).joinToString()}]}""")
        assertEquals(listOf(true, true, true, false), rows.map { it.marked })
    }

    @Test fun emptySearchIsDistinctFromMalformedResponse() {
        assertTrue(FinderGithub.parse("""{"items":[]}""").isEmpty())
        for (value in listOf("{", "[]", "{}", """{"items":null}""", """{"items":{}}""")) {
            val error = assertThrows(FinderException::class.java) { FinderGithub.parse(value) }
            assertEquals(FinderError.INVALID, error.reason)
        }
    }

    @Test fun relativeBlobAndRawFormsReferToTheSameFileOnTheAuthorsBranch() {
        val markdown = """
            [One](./lists/demo.txt)
            [Two](${blob}lists/demo.txt)
            [Ref](${raw.replace("/release/", "/refs/heads/release/")}lists/demo.txt)
            ${raw}lists/demo.txt
            [Three](lists/second.json)
            [Four](${blob}lists/extra.yaml)
            <!-- [Hidden](./lists/hidden.txt) -->
            ![Image](./lists/picture.txt)
        """.trimIndent()
        val links = FinderGithub.links(repo, markdown)
        assertEquals(3, links.size)
        assertEquals(
            setOf("${raw}lists/demo.txt", "${raw}lists/second.json", "${raw}lists/extra.yaml"),
            links.map { it.url }.toSet(),
        )
        assertTrue(links.all { FinderGithub.isRawLink(it.url) })
    }

    @Test fun publicSubscriptionSuffixesReachTheSameRawFileThroughReadmeAndPreview() {
        val suffixes = listOf(
            "auto", "bpf", "gz", "vless", "vmess", "ss", "trojan", "clash", "config",
            "v2ray", "xray", "hysteria2", "hy2", "base64", "json.gz", "AUTO",
        )
        val files = suffixes.map { "lists/sub.$it" }
        val references = raw.replace("/release/", "/refs/heads/release/")
        val markdown = files.joinToString("\n") { file ->
            "[Download]($references$file)\n[View]($blob$file)\n[Local](./$file)"
        }
        val links = FinderGithub.links(repo, markdown)
        assertEquals(files.map { raw + it }, links.map { it.url })
        for (link in links) assertEquals(link.url, finderSource(link.url))
    }

    @Test fun autoSuffixDoesNotRelaxReadmeOriginBranchOrPathChecks() {
        val unsafe = listOf(
            raw.replace(repo.name, "another/project") + "sub.auto",
            raw.replace("/release/", "/refs/heads/main/") + "sub.auto",
            "${raw}bad%2fpath/sub.auto", "${raw}bad//sub.auto", "${raw}../sub.auto",
            "${raw}sub.auto?download=1", "${raw}sub.auto#section", "${raw}README.auto",
            "${raw}credentials/sub.auto", "${raw}sub.auto.exe",
        )
        for (target in unsafe) {
            assertTrue(target, FinderGithub.links(repo, "[Download]($target)").isEmpty())
        }
    }

    @Test fun readmeCannotSupplyAnotherOriginRevisionOrAmbiguousPath() {
        val invalid = listOf(
            "https://example.invalid/demo.txt", raw.replace(".com/", ".com.example.invalid/") + "demo.txt",
            raw.replace(".com/", ".com:8443/") + "demo.txt",
            raw.replace(repo.name, "person/other") + "demo.txt", blob.replace("/release/", "/main/") + "demo.txt",
            "${raw}list.txt?x=1", "${raw}list.txt#section", "${raw}%2e%2e/list.txt",
            "../list.txt", "./lists/../list.txt", "README.md", "image.png",
        )
        for (url in invalid) {
            assertTrue(FinderGithub.links(repo, "[Example]($url)").isEmpty())
        }
    }

    @Test fun duplicateFilenamesAreNumberedOnlyAfterTheSameUrlIsDeduplicated() {
        val markdown = """
            [A](./first/demo.txt)
            [A again](${raw}first/demo.txt)
            [Unique](./first/other.txt)
            [B](./second/demo.txt)
        """.trimIndent()
        val links = FinderGithub.links(repo, markdown)
        assertEquals(listOf("demo.txt · 1", "other.txt", "demo.txt · 2"), links.map { it.title })
        assertEquals(listOf("first/demo.txt", "first/other.txt", "second/demo.txt"), links.map { it.url.removePrefix(raw) })
    }

    @Test fun duplicateLinksDoNotConsumeTheReadmeLimit() {
        val markdown = (1..24).joinToString("\n") { "[A](./lists/$it.txt)\n[B](${raw}lists/$it.txt)" }
        val links = FinderGithub.links(repo, markdown)
        assertEquals(20, links.size)
        assertEquals(20, links.map { it.url }.distinct().size)
    }
}

package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.JsonParser
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.IOException
import java.text.ParsePosition
import java.text.SimpleDateFormat
import java.util.Locale
import okhttp3.HttpUrl.Companion.toHttpUrl

/** Pure translation between public GitHub metadata, author-published links and the picker. */
internal object FinderGithub {
    private const val API = "https://api.github.com"
    private const val WEB = "https://github.com/"
    private const val RAW = "https://raw.githubusercontent.com/"
    private const val LIMIT = 20
    private val words = Regex("[A-Za-zА-Яа-яЁё0-9 _-]{1,80}")
    private val owner = Regex("[A-Za-z0-9][A-Za-z0-9-]{0,38}")
    private val segment = Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
    private val date = Regex("""\d{4}-\d{2}-\d{2}(?:T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?Z)?""")
    private val marker = Regex(
        """white[ _-]*list|бел[а-яё]{1,3}[\s_-]+спис(?:ок|к)|(?:^|[^\p{L}\d])wl(?:$|[^\p{L}\d])""",
        RegexOption.IGNORE_CASE,
    )
    private val sensitive = Regex(
        """(?:^|[\s._/-])(?:token|secret|password|passwd|credentials|private|api[_-]?key|gh[pousr]|github_pat)(?:[\s._/-]|$)""" +
            """|[a-f0-9]{32,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}""",
        RegexOption.IGNORE_CASE,
    )
    private val supported = setOf(
        "txt", "json", "yaml", "yml", "b64", "base64", "conf", "list", "sub", "auto", "bpf", "gz",
        "vless", "vmess", "ss", "trojan", "clash", "config", "v2ray", "xray", "hysteria2", "hy2",
    )
    private val documents = setOf(
        "readme", "license", "changelog", "contributing", "security", "authors", "notice",
        "package", "package-lock", "manifest", "tsconfig", "requirements", "dockerfile", "makefile",
    )
    private val excludedFlags = listOf("private", "archived", "fork")

    fun search(query: String, order: FinderOrder): String {
        val text = query.trim(' ')
        val scope = when {
            text.isEmpty() -> """подписки "белые списки" in:readme"""
            !words.matches(text) || text.none { it.isLetterOrDigit() } || sensitive.containsMatchIn(text) ->
                throw FinderException(FinderError.BAD_QUERY)
            else -> "$text in:name,description,readme"
        }
        val url = "$API/search/repositories".toHttpUrl().newBuilder()
            .addQueryParameter("q", "$scope archived:false fork:false is:public")
            .addQueryParameter("per_page", LIMIT.toString())
        val sort = when (order) {
            FinderOrder.RELEVANCE -> null
            FinderOrder.RECENT -> "updated"
            FinderOrder.STARS -> "stars"
        }
        if (sort != null) url.addQueryParameter("sort", sort).addQueryParameter("order", "desc")
        return url.build().toString()
    }

    private fun invalid(): Nothing = throw FinderException(FinderError.INVALID)

    fun parse(json: String): List<FinderRepo> {
        val items = try {
            JsonReader(json.reader()).use { reader ->
                reader.strictness = Strictness.STRICT
                val root = JsonParser.parseReader(reader)
                if (!root.isJsonObject || reader.peek() != JsonToken.END_DOCUMENT) invalid()
                root.asJsonObject.get("items")?.takeIf { it.isJsonArray }?.asJsonArray ?: invalid()
            }
        } catch (_: JsonParseException) {
            invalid()
        } catch (_: IOException) {
            invalid()
        }
        val calendar = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }
        val results = linkedMapOf<String, FinderRepo>()
        for (item in items) {
            if (!item.isJsonObject) continue
            val row = item.asJsonObject
            if (excludedFlags.any { key ->
                    val flag = row[key] ?: return@any false
                    !flag.isJsonPrimitive || !flag.asJsonPrimitive.isBoolean || flag.asBoolean
                }
            ) continue
            val name = row.string("full_name")?.takeIf(::validName) ?: continue
            val branch = row.string("default_branch")?.takeIf(::validPath) ?: continue
            val stars = row["stargazers_count"]?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }
                ?.asString?.toIntOrNull()?.takeIf { it >= 0 } ?: continue
            val day = row.string("pushed_at")?.takeIf(date::matches)?.take(10) ?: continue
            if (calendar.parse(day, ParsePosition(0)) == null) continue
            val marked = marker.containsMatchIn(name.substringAfter('/')) ||
                marker.containsMatchIn(row.string("description").orEmpty())
            results.putIfAbsent(name.lowercase(), FinderRepo(name, branch, stars, day, marked))
            if (results.size == LIMIT) break
        }
        return results.values.toList()
    }

    private fun JsonObject.string(key: String) =
        get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString

    private fun validName(name: String): Boolean {
        val login = name.substringBefore('/')
        return '/' in name && owner.matches(login) && !login.endsWith('-') && validPart(name.substringAfter('/'))
    }

    private fun validPart(part: String) =
        segment.matches(part) && ".." !in part && !part.endsWith('.') && !part.endsWith(".lock")

    private fun validPath(path: String) = path.length in 1..256 && path.split('/').all(::validPart)

    fun readme(repo: FinderRepo): String {
        if (!validName(repo.name) || !validPath(repo.branch)) invalid()
        return "$API/repos/${repo.name}/readme"
    }

    /** Only canonical raw paths are allowed into the existing subscription preview. */
    fun isRawLink(url: String): Boolean {
        if (!url.startsWith(RAW) || url.length > 512) return false
        val parts = url.removePrefix(RAW).split('/', limit = 3)
        if (parts.size != 3 || !validName(parts[0] + "/" + parts[1])) return false
        val path = parts[2]
        if ('/' !in path || !validPath(path) || sensitive.containsMatchIn(path)) return false
        val file = path.substringAfterLast('/').lowercase()
        if (file.substringBefore('.') in documents) return false
        return '.' !in file || file.substringAfterLast('.') in supported
    }

    /** Match the literal path before URL normalization. Signed URLs and explicit raw refs stay intact. */
    fun downloadAddress(source: String): String {
        if (!source.startsWith(WEB) || source.length > 512 || '?' in source || '#' in source) return source
        val parts = source.removePrefix(WEB).split('/', limit = 4)
        if (parts.size != 4 || (parts[2] != "blob" && parts[2] != "raw")) return source
        val ref = parts[3]
        if ('/' !in ref.removePrefix("refs/heads/")) return source
        val raw = RAW + parts[0] + "/" + parts[1] + "/" + ref
        return if (isRawLink(raw)) raw else source
    }

    private val comments = Regex("""(?s)<!--.*?(?:-->|\z)""")
    private val published = Regex(
        """!?\[[^\]\r\n]{0,256}\]\(\s*<?([^\s<>()]+)>?(?:\s+"[^"\r\n]*")?\s*\)""" +
            """|(?:^|(?<=[\s<|\x60]))(https://[^\s<>|\x60()]+)""",
    )

    fun links(repo: FinderRepo, markdown: String): List<FinderLink> {
        if (!validName(repo.name) || !validPath(repo.branch)) invalid()
        val raw = RAW + repo.name + "/"
        val prefixes = listOf(raw, WEB + repo.name + "/blob/", WEB + repo.name + "/raw/")
        val branch = repo.branch + "/"
        val results = linkedMapOf<String, FinderLink>()
        for (match in published.findAll(comments.replace(markdown, "\n"))) {
            if (match.value.startsWith('!')) continue
            val target = match.groups[1]?.value ?: match.groups[2]!!.value
            val prefix = prefixes.firstOrNull { target.startsWith(it) }
            val path = when {
                prefix != null -> {
                    val ref = target.removePrefix(prefix).removePrefix("refs/heads/")
                    if (!ref.startsWith(branch)) continue
                    ref.removePrefix(branch)
                }
                match.groups[1] != null -> target.removePrefix("./")
                else -> continue
            }
            val url = raw + branch + path
            if (!isRawLink(url)) continue
            results.putIfAbsent(url, FinderLink(path.substringAfterLast('/'), url))
            if (results.size == LIMIT) break
        }
        val counts = results.values.groupingBy { it.title }.eachCount()
        val positions = mutableMapOf<String, Int>()
        return results.values.map { link ->
            if (counts[link.title] == 1) return@map link
            val number = (positions[link.title] ?: 0) + 1
            positions[link.title] = number
            link.copy(title = "${link.title} · $number")
        }
    }
}

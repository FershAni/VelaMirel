package app.velamirel.client.ui.screens

import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.font.FontWeight

private const val NOTES_LIMIT = 12_000
private val link = Regex("""(!?)\[([^\[\]\n]{0,256})\]\(([^()\s]+)\)""")
private val heading = Regex("""^#{1,6}\s+""")
private val alert = Regex("""^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]$""")
private val category = Regex("""^\*\*(Основное обновление|Исправление|Критическое исправление)\*\* · (?=Android )""")

// The update sheet displays text only. Never fetch images or open URLs from release bodies.
internal fun releaseNotesForDisplay(markdown: String): AnnotatedString {
    val result = AnnotatedString.Builder()
    val emphasis = SpanStyle(fontWeight = FontWeight.Bold)
    var gap = false
    for (raw in markdown.take(65_536).dropLastWhile { it.isHighSurrogate() }.lineSequence()) {
        val line = raw.trim().removePrefix(">").trimStart()
        if (line.isEmpty()) {
            gap = true
            continue
        }
        if (line.startsWith("```") || alert.matches(line)) continue
        // The sheet already shows the category. Community links are available on GitHub.
        if (line == "### Сообщество") break
        val label = if (result.length == 0) category.replaceFirst(line, "") else line
        val headingText = heading.replaceFirst(label, "")
        val plain = link.replace(headingText) { m ->
            if (m.groupValues[1].isEmpty()) m.groupValues[2] else ""
        }.replace("**", "").replace("`", "").trim()
        if (plain.isEmpty()) continue
        val text = when {
            plain.startsWith('|') && plain.endsWith('|') -> {
                if (plain.all { it in "|: -\t" }) continue
                plain.trim('|').split('|').joinToString(" — ") { it.trim() }
            }
            plain.startsWith("- ") || plain.startsWith("* ") -> "• " + plain.drop(2)
            else -> plain
        }
        val separator = when {
            result.length == 0 -> ""
            gap -> "\n\n"
            else -> "\n"
        }
        val remaining = NOTES_LIMIT - result.length - separator.length
        if (remaining <= 0) {
            result.append("…")
            break
        }
        val truncated = text.length > remaining
        val visible = if (truncated) text.take(remaining).dropLastWhile { it.isHighSurrogate() }.trimEnd() else text
        if (visible.isNotEmpty()) {
            result.append(separator)
            val start = result.length
            result.append(visible)
            if (label != headingText) result.addStyle(emphasis, start, result.length)
        }
        if (truncated) {
            result.append("…")
            break
        }
        gap = false
    }
    return result.toAnnotatedString()
}

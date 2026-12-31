package app.velamirel.client.ui.screens

internal data class AppFilterDraft(
    val mode: String,
    val bypassRu: Boolean,
    val selected: Set<String>,
) {
    // The full selection includes apps hidden by search, the system filter or package visibility.
    fun withApp(packageName: String, checked: Boolean): AppFilterDraft =
        copy(selected = if (checked) selected + packageName else selected - packageName)

    // Compose listSaver treats an empty list as absent. Keep the two header fields even after Clear.
    fun save(): List<String> = listOf(mode, bypassRu.toString()) + selected

    companion object {
        fun restore(saved: List<String>): AppFilterDraft? {
            if (saved.size < 2) return null
            val bypass = saved[1].toBooleanStrictOrNull() ?: return null
            return AppFilterDraft(saved[0], bypass, saved.drop(2).toSet())
        }
    }
}

// Each press has a distinct identity, even when the user reverts an edit and retries immediately.
internal class AppFilterValidation(val draft: AppFilterDraft) {
    fun isCurrent(pending: AppFilterValidation?, current: AppFilterDraft): Boolean =
        pending === this && current == draft && draft.mode == "whitelist"
}

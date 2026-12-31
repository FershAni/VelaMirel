package app.velamirel.xraylab

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource

@Composable
internal fun CatalogCapacity(occupied: Int, activeUnique: Int) {
    Hint(stringResource(R.string.xr_catalog_capacity, occupied, MAX_SOURCES, activeUnique))
}

@Composable
internal fun StoredProfileCapacity(row: SourceRow) {
    Hint(stringResource(R.string.xr_profile_capacity, row.retainedCount, Vless.MAX_PROFILES, row.count))
}

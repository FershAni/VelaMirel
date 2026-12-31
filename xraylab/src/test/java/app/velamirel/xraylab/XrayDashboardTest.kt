package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayDashboardTest {
    @Test fun activeSessionAlwaysOverridesSavedNavigation() {
        DashboardPage.entries.forEach { saved ->
            assertEquals(DashboardPage.HOME, saved.visible(active = true))
            assertEquals(saved, saved.visible(active = false))
        }
        assertNull(DashboardPage.HOME.parent(hasSources = true))
        assertEquals(DashboardPage.HOME, DashboardPage.SERVERS.parent(hasSources = true))
        assertEquals(DashboardPage.HOME, DashboardPage.SUBSCRIPTIONS.parent(hasSources = true))
        assertEquals(DashboardPage.HOME, DashboardPage.IMPORT.parent(hasSources = false))
        assertEquals(DashboardPage.SUBSCRIPTIONS, DashboardPage.IMPORT.parent(hasSources = true))
    }

    @Test fun automaticActionNeverConnectsWithAnEmptyOrUnreadableCatalog() {
        assertEquals(DashboardAction.ADD, dashboardAction(0, hasSources = false, unreadable = false, extend = true))
        assertEquals(DashboardAction.MANAGE, dashboardAction(0, hasSources = true, unreadable = false, extend = false))
        assertEquals(DashboardAction.MANAGE, dashboardAction(2, hasSources = true, unreadable = true, extend = true))
        assertEquals(DashboardAction.CONNECT, dashboardAction(2, hasSources = true, unreadable = false, extend = false))
        assertEquals(DashboardAction.CONTINUE, dashboardAction(2, hasSources = true, unreadable = false, extend = true))
    }

    @Test fun routeEditorDoesNotDependOnProfileCountOrObstructDialogs() {
        assertTrue(DashboardPage.HOME.showsRoutes(dialogOpen = false))
        assertFalse(DashboardPage.HOME.showsRoutes(dialogOpen = true))
        assertFalse(DashboardPage.IMPORT.showsRoutes(dialogOpen = false))
        assertFalse(DashboardPage.SUBSCRIPTIONS.showsRoutes(dialogOpen = false))
        assertFalse(DashboardPage.SERVERS.showsRoutes(dialogOpen = false))
    }

    @Test fun hybridNeverPromisesAllAppsUseXray() {
        assertEquals(R.string.xr_scope, dashboardScope(hybrid = false))
        assertEquals(R.string.xd_hybrid_scope, dashboardScope(hybrid = true))
    }
}

package app.velamirel.client

import android.app.Application
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.xraylab.HybridDpiHost
import app.velamirel.xraylab.HybridDpiLease

/** Also available when Android recreates XrayActivity without first opening MainActivity. */
class VelaApplication : Application(), HybridDpiHost {
    override suspend fun acquireHybridDpi(mobile: Boolean, bind: (Int) -> Boolean): HybridDpiLease? =
        VelaDpiProxyController.acquireHybridDpi(this, mobile, bind)
}

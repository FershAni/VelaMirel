package app.velamirel.client.vpn

internal enum class PhysicalSocketBind {
    BOUND,
    NO_NETWORK,
    STALE,
    BIND_FAILED,
    REJECTED,
}

internal fun bindPhysicalSocket(
    expectedGeneration: Long,
    snapshotGeneration: Long?,
    requireVpnProtection: Boolean,
    protectSocket: () -> Boolean,
    bindSocket: () -> Boolean,
    isSnapshotCurrent: () -> Boolean,
): PhysicalSocketBind {
    if (snapshotGeneration == null) return PhysicalSocketBind.NO_NETWORK
    if (expectedGeneration > 0L && snapshotGeneration != expectedGeneration) return PhysicalSocketBind.STALE
    val protected = protectSocket()
    if (requireVpnProtection && !protected) return PhysicalSocketBind.REJECTED
    if (!isSnapshotCurrent()) return PhysicalSocketBind.STALE
    if (!bindSocket()) return PhysicalSocketBind.BIND_FAILED
    if (!isSnapshotCurrent()) return PhysicalSocketBind.STALE
    return PhysicalSocketBind.BOUND
}

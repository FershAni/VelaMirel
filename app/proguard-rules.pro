# Vela Mirel — Native JNI & Prebuilt Binary Contract Keep Rules

# 1. libvelacore.so JNI & reverse-JNI callbacks
-keep class app.velamirel.client.core.VelaNative {
    public static int onNativeProtectSocket(int);
    public static void onNativeLog(int, byte[]);
    private static native *** native*(...);
}

# 2. libmasquevpn.so exact JNI class & 5 reverse-JNI serviceCallback methods (MBC-001)
-keep class com.mirrly.tgproxy.service.masque.MasqueNativeEngine { *; }
-keep interface com.mirrly.tgproxy.service.masque.MasqueServiceCallback { *; }
-keepclassmembers class * implements com.mirrly.tgproxy.service.masque.MasqueServiceCallback {
    public int protectAndBindSocket(int, long, boolean);
    public int getUnderlyingFamilyMask();
    public long getUnderlyingNetworkGeneration();
    public java.lang.String[] resolveUnderlyingHost(java.lang.String);
    public boolean onIdentityRefreshed(byte[]);
}

# 3. Gson JSON payloads under R8 full mode
-keepclassmembers class app.velamirel.client.core.MasqueStartConfigPayload {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.MasqueDomainRule {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.VelaCoreInfo {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.DpiTelemetrySnapshot {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.TunTelemetrySnapshot {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.AwgEnrollmentResult {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.TunWarpConfigPayload {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.MasqueStatusSnapshot {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.core.AutopilotStatusSnapshot {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.warp.CustomAwgProfile {
    <fields>;
    <init>(...);
}
-keepclassmembers class app.velamirel.client.warp.CustomAwgSummary {
    <fields>;
    <init>(...);
}

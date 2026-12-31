-keep class app.velamirel.xraylab.NativeBridge { native <methods>; }
-keep class app.velamirel.xraylab.SocketGuard {
    boolean bind(int);
    void disconnected();
    java.lang.String hybridConfig();
    int routeApp(int, byte[], int, byte[], int);
    void routeEvent(int);
}

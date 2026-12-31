#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "_cgo_export.h"

typedef struct {
    JavaVM *vm;
    jobject object;
    jmethodID method;
    jmethodID stopped;
    jmethodID route_app;
    jmethodID route_event;
} Binding;

static JNIEnv *get_env(Binding *b, int *detach) {
    JNIEnv *env = NULL;
    int status = (*b->vm)->GetEnv(b->vm, (void **)&env, JNI_VERSION_1_6);
    *detach = status == JNI_EDETACHED;
    if (*detach) status = (*b->vm)->AttachCurrentThread(b->vm, &env, NULL);
    return status == JNI_OK ? env : NULL;
}

int protected_bind(uintptr_t ref, int fd) {
    Binding *b = (Binding *)ref;
    int detach;
    JNIEnv *env = get_env(b, &detach);
    if (!env) return 0;
    jboolean ok = (*env)->CallBooleanMethod(env, b->object, b->method, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    if (detach) (*b->vm)->DetachCurrentThread(b->vm);
    return ok == JNI_TRUE;
}

// Workers may already be attached. Release the two local refs even in that
// case, and turn lookup exceptions into an explicit denial, never appDefault.
int route_app(uintptr_t ref, int protocol, const uint8_t *src, int len, int sport,
              const uint8_t *dst, int dport) {
    Binding *b = (Binding *)ref;
    int detach;
    JNIEnv *env = get_env(b, &detach);
    if (!env) return -1;
    jint result = -1;
    jbyteArray local = (*env)->NewByteArray(env, len);
    jbyteArray remote = local ? (*env)->NewByteArray(env, len) : NULL;
    if (!remote) goto done;
    (*env)->SetByteArrayRegion(env, local, 0, len, (const jbyte *)src);
    if ((*env)->ExceptionCheck(env)) goto done;
    (*env)->SetByteArrayRegion(env, remote, 0, len, (const jbyte *)dst);
    if ((*env)->ExceptionCheck(env)) goto done;
    result = (*env)->CallIntMethod(env, b->object, b->route_app,
                                   (jint)protocol, local, (jint)sport, remote, (jint)dport);
done:
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = -1;
    }
    if (remote) (*env)->DeleteLocalRef(env, remote);
    if (local) (*env)->DeleteLocalRef(env, local);
    if (detach) (*b->vm)->DetachCurrentThread(b->vm);
    return result;
}

void route_event(uintptr_t ref, int code) {
    Binding *b = (Binding *)ref;
    int detach;
    JNIEnv *env = get_env(b, &detach);
    if (!env) return;
    (*env)->CallVoidMethod(env, b->object, b->route_event, (jint)code);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (detach) (*b->vm)->DetachCurrentThread(b->vm);
}

void device_stopped(uintptr_t ref) {
    Binding *b = (Binding *)ref;
    int detach;
    JNIEnv *env = get_env(b, &detach);
    if (!env) return;
    (*env)->CallVoidMethod(env, b->object, b->stopped);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (detach) (*b->vm)->DetachCurrentThread(b->vm);
}

void release_binding(uintptr_t ref) {
    Binding *b = (Binding *)ref;
    int detach;
    JNIEnv *env = get_env(b, &detach);
    if (env) {
        (*env)->DeleteGlobalRef(env, b->object);
        if (detach) (*b->vm)->DetachCurrentThread(b->vm);
    }
    free(b);
}

JNIEXPORT jint JNICALL Java_app_velamirel_xraylab_NativeBridge_open(
    JNIEnv *env, jobject self, jbyteArray json, jint fd, jobject guard, jintArray metrics) {
    if (!json || !guard || (metrics && (*env)->GetArrayLength(env, metrics) != 5)) return -1;
    jsize n = (*env)->GetArrayLength(env, json);
    if (n <= 0 || n > 65536) return -1;
    jclass cls = (*env)->GetObjectClass(env, guard);
    if (!cls) return -1;
    jmethodID method = (*env)->GetMethodID(env, cls, "bind", "(I)Z");
    if (!method) return -1;
    jmethodID stopped = (*env)->GetMethodID(env, cls, "disconnected", "()V");
    if (!stopped) return -1;
    jmethodID config = (*env)->GetMethodID(env, cls, "hybridConfig", "()Ljava/lang/String;");
    if (!config) return -1;
    jmethodID app = (*env)->GetMethodID(env, cls, "routeApp", "(I[BI[BI)I");
    if (!app) return -1;
    jmethodID event = (*env)->GetMethodID(env, cls, "routeEvent", "(I)V");
    if (!event) return -1;
    jstring rules = (jstring)(*env)->CallObjectMethod(env, guard, config);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return -1; }
    if (!rules) return -1;
    jsize policy_len = (*env)->GetStringUTFLength(env, rules);
    if (policy_len < 0 || policy_len > 65536) return -1;
    Binding *b = calloc(1, sizeof(Binding));
    char *data = malloc(n);
    if (!b || !data || (*env)->GetJavaVM(env, &b->vm) != JNI_OK) {
        free(b); free(data); return -1;
    }
    (*env)->GetByteArrayRegion(env, json, 0, n, (jbyte *)data);
    if ((*env)->ExceptionCheck(env)) { free(data); free(b); return -1; }
    b->method = method;
    b->stopped = stopped;
    b->route_app = app;
    b->route_event = event;
    b->object = (*env)->NewGlobalRef(env, guard);
    if (!b->object) { free(data); free(b); return -1; }
    const char *policy = (*env)->GetStringUTFChars(env, rules, NULL);
    if (!policy) {
        (*env)->DeleteGlobalRef(env, b->object);
        memset(data, 0, n);
        free(data); free(b); return -1;
    }
    // Synchronous output only. Go never retains this buffer in the dialer.
    jint fields[5] = {-1, 0, 0, 0, 0};
    jint result = VelaOpen(data, n, fd, (uintptr_t)b, fields, (char *)policy, policy_len);
    (*env)->ReleaseStringUTFChars(env, rules, policy);
    if (metrics) (*env)->SetIntArrayRegion(env, metrics, 0, 5, fields);
    memset(data, 0, n);
    free(data);
    return result;
}

JNIEXPORT void JNICALL Java_app_velamirel_xraylab_NativeBridge_close(JNIEnv *env, jobject self) {
    VelaClose();
}

JNIEXPORT jint JNICALL Java_app_velamirel_xraylab_NativeBridge_healthEch(
    JNIEnv *env, jobject self, jint fd, jbyteArray config) {
    if (!config || fd < 0) return 4;
    jsize n = (*env)->GetArrayLength(env, config);
    if (n <= 0 || n > 65535) return 4;
    char *data = malloc(n);
    if (!data) return 4;
    (*env)->GetByteArrayRegion(env, config, 0, n, (jbyte *)data);
    jint result = (*env)->ExceptionCheck(env) ? 4 : VelaHealthEch(fd, data, n);
    free(data);
    return result;
}

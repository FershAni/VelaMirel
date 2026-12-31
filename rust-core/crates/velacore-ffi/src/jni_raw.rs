//! Minimal, zero-dependency JNI 1.6 C-ABI bindings verified via NDK `_Static_assert`.
//! Uses RFC 3629 UTF-8 `jbyteArray` transfers to eliminate Modified-UTF8 (`NewStringUTF`) aborts.

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{c_char, c_void};

pub type jint = i32;
pub type jlong = i64;
pub type jboolean = u8;
pub type jbyte = i8;
pub type jsize = i32;

pub type jobject = *mut c_void;
pub type jclass = jobject;
pub type jbyteArray = jobject;
pub type jmethodID = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
pub union jvalue {
    pub z: jboolean,
    pub b: jbyte,
    pub i: jint,
    pub j: jlong,
    pub l: jobject,
}

pub const JNI_OK: jint = 0;
pub const JNI_VERSION_1_6: jint = 0x0001_0006;

#[repr(C)]
pub struct JNIEnv {
    pub functions: *const *const c_void,
}

#[repr(C)]
pub struct JavaVM {
    pub functions: *const *const c_void,
}

unsafe impl Send for JavaVM {}
unsafe impl Sync for JavaVM {}

// Verified JNINativeInterface pointer-table indices (proven against NDK 27 jni.h):
const IDX_FIND_CLASS: usize = 6;
const IDX_EXCEPTION_CLEAR: usize = 17;
const IDX_NEW_GLOBAL_REF: usize = 21;
const IDX_DELETE_GLOBAL_REF: usize = 22;
const IDX_DELETE_LOCAL_REF: usize = 23;
const IDX_GET_STATIC_METHOD_ID: usize = 113;
const IDX_CALL_STATIC_INT_METHOD_A: usize = 131;
const IDX_CALL_STATIC_VOID_METHOD_A: usize = 143;
const IDX_GET_ARRAY_LENGTH: usize = 171;
const IDX_NEW_BYTE_ARRAY: usize = 176;
const IDX_GET_BYTE_ARRAY_REGION: usize = 200;
const IDX_SET_BYTE_ARRAY_REGION: usize = 208;
const IDX_REGISTER_NATIVES: usize = 215;
const IDX_EXCEPTION_CHECK: usize = 228;

// Verified JNIInvokeInterface pointer-table indices:
const VM_IDX_GET_ENV: usize = 6;
const VM_IDX_ATTACH_CURRENT_THREAD_AS_DAEMON: usize = 7;

#[inline]
unsafe fn env_fn<F: Copy>(env: *mut JNIEnv, idx: usize) -> F {
    unsafe {
        let table = (*env).functions;
        let slot = table.add(idx);
        std::mem::transmute_copy(&*slot)
    }
}

#[cfg(target_os = "android")]
pub unsafe fn register_native(
    env: *mut JNIEnv,
    clazz: jclass,
    name: &std::ffi::CStr,
    signature: &std::ffi::CStr,
    function: *const c_void,
) -> bool {
    #[repr(C)]
    struct NativeMethod {
        name: *const c_char,
        signature: *const c_char,
        function: *const c_void,
    }
    type RegisterFn = unsafe extern "system" fn(*mut JNIEnv, jclass, *const NativeMethod, jint) -> jint;
    let method = NativeMethod { name: name.as_ptr(), signature: signature.as_ptr(), function };
    unsafe {
        let register: RegisterFn = env_fn(env, IDX_REGISTER_NATIVES);
        let rc = register(env, clazz, &method, 1);
        let exception = clear_pending_exception(env);
        rc == 0 && !exception
    }
}

#[inline]
unsafe fn vm_fn<F: Copy>(vm: *mut JavaVM, idx: usize) -> F {
    unsafe {
        let table = (*vm).functions;
        let slot = table.add(idx);
        std::mem::transmute_copy(&*slot)
    }
}

pub unsafe fn get_or_attach_daemon_env(vm: *mut JavaVM) -> Option<*mut JNIEnv> {
    if vm.is_null() {
        return None;
    }
    unsafe {
        type GetEnvFn = unsafe extern "system" fn(*mut JavaVM, *mut *mut c_void, jint) -> jint;
        type AttachDaemonFn =
            unsafe extern "system" fn(*mut JavaVM, *mut *mut JNIEnv, *mut c_void) -> jint;

        let mut raw_env: *mut c_void = std::ptr::null_mut();
        let get_env: GetEnvFn = vm_fn(vm, VM_IDX_GET_ENV);
        if get_env(vm, &mut raw_env, JNI_VERSION_1_6) == JNI_OK && !raw_env.is_null() {
            return Some(raw_env.cast::<JNIEnv>());
        }

        let mut attached: *mut JNIEnv = std::ptr::null_mut();
        let attach: AttachDaemonFn = vm_fn(vm, VM_IDX_ATTACH_CURRENT_THREAD_AS_DAEMON);
        if attach(vm, &mut attached, std::ptr::null_mut()) == JNI_OK && !attached.is_null() {
            Some(attached)
        } else {
            None
        }
    }
}

pub unsafe fn clear_pending_exception(env: *mut JNIEnv) -> bool {
    if env.is_null() {
        return false;
    }
    unsafe {
        type CheckFn = unsafe extern "system" fn(*mut JNIEnv) -> jboolean;
        type ClearFn = unsafe extern "system" fn(*mut JNIEnv);
        let check: CheckFn = env_fn(env, IDX_EXCEPTION_CHECK);
        if check(env) != 0 {
            let clear: ClearFn = env_fn(env, IDX_EXCEPTION_CLEAR);
            clear(env);
            true
        } else {
            false
        }
    }
}

pub unsafe fn find_global_class(env: *mut JNIEnv, class_name_c: *const c_char) -> Option<jclass> {
    if env.is_null() {
        return None;
    }
    unsafe {
        type FindClassFn = unsafe extern "system" fn(*mut JNIEnv, *const c_char) -> jclass;
        type NewGlobalRefFn = unsafe extern "system" fn(*mut JNIEnv, jobject) -> jobject;
        type DeleteLocalRefFn = unsafe extern "system" fn(*mut JNIEnv, jobject);

        let find: FindClassFn = env_fn(env, IDX_FIND_CLASS);
        let local = find(env, class_name_c);
        if clear_pending_exception(env) || local.is_null() {
            return None;
        }
        let new_global: NewGlobalRefFn = env_fn(env, IDX_NEW_GLOBAL_REF);
        let global = new_global(env, local);
        let del_local: DeleteLocalRefFn = env_fn(env, IDX_DELETE_LOCAL_REF);
        del_local(env, local);
        if clear_pending_exception(env) || global.is_null() {
            None
        } else {
            Some(global)
        }
    }
}

pub unsafe fn get_static_method_id(
    env: *mut JNIEnv,
    clazz: jclass,
    name_c: *const c_char,
    sig_c: *const c_char,
) -> Option<jmethodID> {
    if env.is_null() || clazz.is_null() {
        return None;
    }
    unsafe {
        type GetStaticMethodFn =
            unsafe extern "system" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jmethodID;
        let get_mid: GetStaticMethodFn = env_fn(env, IDX_GET_STATIC_METHOD_ID);
        let mid = get_mid(env, clazz, name_c, sig_c);
        if clear_pending_exception(env) || mid.is_null() {
            None
        } else {
            Some(mid)
        }
    }
}

pub unsafe fn call_static_int_method(
    env: *mut JNIEnv,
    clazz: jclass,
    method: jmethodID,
    args: &[jvalue],
) -> Option<jint> {
    if env.is_null() || clazz.is_null() || method.is_null() {
        return None;
    }
    unsafe {
        type CallFn =
            unsafe extern "system" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue) -> jint;
        let call: CallFn = env_fn(env, IDX_CALL_STATIC_INT_METHOD_A);
        let ptr = if args.is_empty() {
            std::ptr::null()
        } else {
            args.as_ptr()
        };
        let out = call(env, clazz, method, ptr);
        if clear_pending_exception(env) {
            None
        } else {
            Some(out)
        }
    }
}

pub unsafe fn call_static_void_method(
    env: *mut JNIEnv,
    clazz: jclass,
    method: jmethodID,
    args: &[jvalue],
) {
    if env.is_null() || clazz.is_null() || method.is_null() {
        return;
    }
    unsafe {
        type CallFn = unsafe extern "system" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue);
        let call: CallFn = env_fn(env, IDX_CALL_STATIC_VOID_METHOD_A);
        let ptr = if args.is_empty() {
            std::ptr::null()
        } else {
            args.as_ptr()
        };
        call(env, clazz, method, ptr);
        let _ = clear_pending_exception(env);
    }
}

pub unsafe fn delete_local_ref(env: *mut JNIEnv, obj: jobject) {
    if env.is_null() || obj.is_null() {
        return;
    }
    unsafe {
        type DeleteLocalRefFn = unsafe extern "system" fn(*mut JNIEnv, jobject);
        let del: DeleteLocalRefFn = env_fn(env, IDX_DELETE_LOCAL_REF);
        del(env, obj);
    }
}

pub unsafe fn read_byte_array(env: *mut JNIEnv, arr: jbyteArray) -> Vec<u8> {
    if env.is_null() || arr.is_null() {
        return Vec::new();
    }
    unsafe {
        type LenFn = unsafe extern "system" fn(*mut JNIEnv, jobject) -> jsize;
        type RegionFn =
            unsafe extern "system" fn(*mut JNIEnv, jbyteArray, jsize, jsize, *mut jbyte);

        let get_len: LenFn = env_fn(env, IDX_GET_ARRAY_LENGTH);
        let len = get_len(env, arr);
        if clear_pending_exception(env) || len <= 0 {
            return Vec::new();
        }
        let usize_len = (len as usize).min(4 * 1024 * 1024);
        let mut out = vec![0u8; usize_len];
        let get_region: RegionFn = env_fn(env, IDX_GET_BYTE_ARRAY_REGION);
        get_region(env, arr, 0, usize_len as jsize, out.as_mut_ptr().cast::<jbyte>());
        if clear_pending_exception(env) {
            Vec::new()
        } else {
            out
        }
    }
}

pub unsafe fn read_utf8_string(env: *mut JNIEnv, arr: jbyteArray) -> String {
    let bytes = unsafe { read_byte_array(env, arr) };
    String::from_utf8_lossy(&bytes).into_owned()
}

pub unsafe fn new_byte_array(env: *mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    unsafe {
        type NewFn = unsafe extern "system" fn(*mut JNIEnv, jsize) -> jbyteArray;
        type SetFn =
            unsafe extern "system" fn(*mut JNIEnv, jbyteArray, jsize, jsize, *const jbyte);

        let new_arr: NewFn = env_fn(env, IDX_NEW_BYTE_ARRAY);
        let len = bytes.len().min(i32::MAX as usize) as jsize;
        let arr = new_arr(env, len);
        if clear_pending_exception(env) || arr.is_null() {
            return std::ptr::null_mut();
        }
        if len > 0 {
            let set_region: SetFn = env_fn(env, IDX_SET_BYTE_ARRAY_REGION);
            set_region(env, arr, 0, len, bytes.as_ptr().cast::<jbyte>());
            if clear_pending_exception(env) {
                return std::ptr::null_mut();
            }
        }
        arr
    }
}

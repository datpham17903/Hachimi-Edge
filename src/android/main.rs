use std::{ffi::CStr, os::raw::{c_char, c_int, c_void}, sync::atomic::{AtomicBool, AtomicI32, Ordering}, time::Duration};
use jni::{sys::jint, JavaVM};
use once_cell::sync::OnceCell;

use crate::core::Hachimi;

use super::{frame_rate, game_impl, hook, integrity, plugin_loader};

#[allow(non_camel_case_types)]
type JniOnLoadFn = extern "C" fn(vm: JavaVM, reserved: *mut c_void) -> jint;

const LIBRARY_NAME: &CStr = c"libmain_orig.so";
const JNI_ONLOAD_NAME: &CStr = c"JNI_OnLoad";

static JAVA_VM: OnceCell<JavaVM> = OnceCell::new();

static BRIDGE_INIT: AtomicBool = AtomicBool::new(false);

pub(crate) fn java_vm() -> Option<&'static JavaVM> {
    JAVA_VM.get()
}

extern "C" {
    fn __android_log_print(prio: c_int, tag: *const c_char, fmt: *const c_char, ...) -> c_int;
}

static TRACE_FD: AtomicI32 = AtomicI32::new(-1);

pub(crate) fn set_trace_fd(fd: c_int) {
    TRACE_FD.store(fd, Ordering::Release);
}

/// Mirror btrace lines into a file on sdcard: logcat's per-process quota
/// drops lines during the hook storm / trap bursts, and the file survives
/// the process death we are trying to diagnose.
pub(crate) fn open_trace_file() {
    let fd = unsafe {
        libc::open(
            c"/sdcard/Android/media/com.cygames.umamusume/hachimi/trace.log".as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
            0o644,
        )
    };
    if fd >= 0 {
        set_trace_fd(fd);
        btrace("trace file opened");
    }
}

pub(crate) fn btrace(msg: &str) {
    unsafe {
        let mut buf = msg.as_bytes().to_vec();
        buf.push(0);
        __android_log_print(4, c"HachimiBridge".as_ptr(), c"%s".as_ptr(), buf.as_ptr() as *const c_char);
    }
    let fd = TRACE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        // Timestamp the file copy: logcat drops these lines under quota, and
        // the trace is the only surviving timeline.
        let ts = unsafe {
            let mut t: libc::timespec = std::mem::zeroed();
            if libc::clock_gettime(libc::CLOCK_REALTIME, &mut t) == 0 {
                let ms = (t.tv_sec as i64) * 1000 + (t.tv_nsec / 1_000_000) as i64;
                format!(
                    "{:02}:{:02}:{:02}.{:03} ",
                    (ms / 3_600_000) % 24,
                    (ms / 60_000) % 60,
                    (ms / 1000) % 60,
                    ms % 1000
                )
            }
            else {
                String::new()
            }
        };
        let mut buf = ts.into_bytes();
        buf.extend_from_slice(msg.as_bytes());
        buf.push(b'\n');
        unsafe {
            libc::write(fd, buf.as_ptr() as *const c_void, buf.len());
        }
    }
}

// JNI_GetCreatedJavaVMs lives in libandroid_runtime.so, which is not a
// DT_NEEDED of this library — resolve it at runtime instead of linking.
fn dlopen_traced(name: &str) -> *mut c_void {
    let mut buf = name.as_bytes().to_vec();
    buf.push(0);
    let h = unsafe { libc::dlopen(CStr::from_bytes_with_nul(&buf).unwrap().as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
    if h.is_null() {
        let err = unsafe { libc::dlerror() };
        let err_str = if err.is_null() {
            "null".to_owned()
        } else {
            unsafe { CStr::from_ptr(err).to_string_lossy().into_owned() }
        };
        btrace(&format!("dlopen({}) failed: {}", name, err_str));
    }
    h
}

/// Resolve JNI_GetCreatedJavaVMs without dlopen: the caller's linker
/// namespace may not be allowed to open libandroid_runtime.so by name or
/// path, but the library is already loaded process-wide, so a
/// RTLD_DEFAULT symbol lookup (or, failing that, parsing the mapped ELF)
/// finds it without opening the file.
fn find_jni_get_created_java_vms() -> Option<usize> {
    unsafe {
        let sym = libc::dlsym(libc::RTLD_DEFAULT, c"JNI_GetCreatedJavaVMs".as_ptr());
        if !sym.is_null() {
            return Some(sym as usize);
        }
        btrace("dlsym(RTLD_DEFAULT) missed; falling back to ELF scan");
    }
    // Fallback: locate libandroid_runtime.so in /proc/self/maps and parse
    // its dynsym/dynstr to compute the symbol address.
    let map = std::fs::read_to_string("/proc/self/maps").ok()?;
    let path = map
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .find(|p| p.ends_with("/libandroid_runtime.so"))?
        .to_owned();
    btrace(&format!("maps path: {}", path));
    let base = map
        .lines()
        .find(|l| l.split_whitespace().last() == Some(path.as_str()))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|range| range.split('-').next())
        .and_then(|h| usize::from_str_radix(h, 16).ok())?;
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            btrace(&format!("read({}) failed: {}", path, e));
            return None;
        }
    };
    btrace(&format!("read {} bytes, base {:#x}", data.len(), base));
    match elf_sym_value(&data, base, "JNI_GetCreatedJavaVMs") {
        Some(a) => {
            btrace(&format!("elf sym addr {:#x}", a));
            Some(a)
        }
        None => {
            btrace("elf sym lookup failed");
            None
        }
    }
}

fn elf_sym_value(data: &[u8], base: usize, want: &str) -> Option<usize> {
    let le64 = |off: usize| -> Option<u64> {
        data.get(off..off + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    let le32 = |off: usize| -> Option<u32> {
        data.get(off..off + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let le16 = |off: usize| -> Option<u16> {
        data.get(off..off + 2).map(|b| u16::from_le_bytes(b.try_into().unwrap()))
    };
    let e_phoff = le64(0x20)? as usize;
    let e_phentsize = le16(0x36)? as usize;
    let e_phnum = le16(0x38)? as usize;
    let mut strtab: u64 = 0;
    let mut symtab: u64 = 0;
    let mut hash: u64 = 0;
    for i in 0..e_phnum {
        let ph = e_phoff + i * e_phentsize;
        if le32(ph)? != 2 {
            continue;
        }
        let p_offset = le64(ph + 8)? as usize;
        let p_filesz = le64(ph + 32)? as usize;
        let mut off = p_offset;
        while off + 16 <= p_offset + p_filesz {
            let tag = le64(off)? as u32;
            let val = le64(off + 8)?;
            off += 16;
            if tag == 0 {
                break;
            }
            if tag == 5 {
                strtab = val;
            }
            if tag == 6 {
                symtab = val;
            }
            if tag == 4 {
                hash = val;
            }
            let _ = hash;
        }
    }
    if strtab == 0 || symtab == 0 {
        return None;
    }
    // Symbol count from the .dynsym section header (SHT_DYNSYM = 11).
    let e_shoff = le64(0x28)? as usize;
    let e_shentsize = le16(0x3a)? as usize;
    let e_shnum = le16(0x3c)? as usize;
    let mut sym_count: usize = 0;
    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        if le32(sh + 4)? != 11 {
            continue;
        }
        let sh_size = le64(sh + 32)? as usize;
        sym_count = sh_size / 24;
        break;
    }
    if sym_count == 0 {
        return None;
    }
    let read_cstr = |off: usize| -> Option<String> {
        let mut end = off;
        while *data.get(end)? != 0 {
            end += 1;
        }
        String::from_utf8(data.get(off..end)?.to_vec()).ok()
    };
    for idx in 0..sym_count {
        let name_off = le32(symtab as usize + idx * 24)? as usize;
        if read_cstr(strtab as usize + name_off)? == want {
            let value = le64(symtab as usize + idx * 24 + 8)?;
            return Some(base + value as usize);
        }
    }
    None
}

fn created_java_vm() -> Option<*mut jni::sys::JavaVM> {
    let addr = find_jni_get_created_java_vms()?;
    type GetVmsFn = extern "C" fn(
        *mut *mut jni::sys::JavaVM,
        jni::sys::jsize,
        *mut jni::sys::jsize,
    ) -> jint;
    let f: GetVmsFn = unsafe { std::mem::transmute(addr) };
    unsafe {
        let mut ptr: *mut jni::sys::JavaVM = std::ptr::null_mut();
        let mut cnt: jni::sys::jsize = 0;
        if f(&mut ptr, 1, &mut cnt) != 0 || ptr.is_null() {
            return None;
        }
        Some(ptr)
    }
}

#[allow(dead_code)]
fn created_java_vm_old() -> Option<*mut jni::sys::JavaVM> {
    unsafe {
        let mut h = dlopen_traced("libandroid_runtime.so");
        if h.is_null() {
            h = dlopen_traced("/system/lib64/libandroid_runtime.so");
        }
        if h.is_null() {
            h = dlopen_traced("/system_ext/lib64/libandroid_runtime.so");
        }
        if h.is_null() {
            if let Ok(map) = std::fs::read_to_string("/proc/self/maps") {
                for line in map.lines() {
                    if let Some(path) = line.split_whitespace().last() {
                        if path.ends_with("/libandroid_runtime.so") {
                            h = dlopen_traced(path);
                            if !h.is_null() {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if h.is_null() {
            btrace("libandroid_runtime.so not found anywhere");
            return None;
        }
        let sym = libc::dlsym(h, c"JNI_GetCreatedJavaVMs".as_ptr());
        if sym.is_null() {
            btrace("dlsym(JNI_GetCreatedJavaVMs) failed");
            return None;
        }
        type GetVmsFn = extern "C" fn(
            *mut *mut jni::sys::JavaVM,
            jni::sys::jsize,
            *mut jni::sys::jsize,
        ) -> jint;
        let f: GetVmsFn = std::mem::transmute(sym);
        let mut ptr: *mut jni::sys::JavaVM = std::ptr::null_mut();
        let mut cnt: jni::sys::jsize = 0;
        if f(&mut ptr, 1, &mut cnt) != 0 || ptr.is_null() {
            return None;
        }
        Some(ptr)
    }
}

/// Entry point used by proxy-style hosts that dlopen this library as a
/// "bridge" (e.g. libuma_bridge.so): one-shot, spawns the real init in a
/// background thread and returns immediately.
#[no_mangle]
pub extern "C" fn uma_android_init() -> bool {
    if BRIDGE_INIT.swap(true, Ordering::SeqCst) {
        return true;
    }
    std::thread::Builder::new()
        .name("hachimi-bridge".to_owned())
        .spawn(bridge_full_init)
        .ok();
    true
}

fn bridge_full_init() {
    std::panic::set_hook(Box::new(|info| {
        btrace(&format!("panic: {}", info));
    }));
    btrace("thread started");
    open_trace_file();
    integrity::install_trap_logger();
    unsafe {
        let vm_ptr = match created_java_vm() {
            Some(p) => {
                btrace("java vm found");
                p
            }
            None => {
                btrace("no created Java VM found");
                return;
            }
        };
        let _ = JAVA_VM.set(match JavaVM::from_raw(vm_ptr) {
            Ok(v) => v,
            Err(e) => {
                btrace(&format!("JavaVM::from_raw failed: {}", e));
                return;
            }
        });
        let vm = match JavaVM::from_raw(vm_ptr) {
            Ok(v) => v,
            Err(e) => {
                btrace(&format!("JavaVM::from_raw failed: {}", e));
                return;
            }
        };
        let mut env = match vm.attach_current_thread() {
            Ok(e) => e,
            Err(e) => {
                btrace(&format!("attach to JVM failed: {}", e));
                return;
            }
        };
        btrace("attached to JVM");
        game_impl::check_internal_files_marker(&mut env);
        if !Hachimi::init() {
            btrace("Hachimi::init failed");
            return;
        }
        btrace("Hachimi::init ok");
        frame_rate::install();
        let hachimi = Hachimi::instance();

        // The game dlopened libil2cpp before this library was loaded, so the
        // dlopen hook never saw it; grab the handle manually.
        let mut handle: *mut c_void = std::ptr::null_mut();
        for _ in 0..60 {
            handle = libc::dlopen(c"libil2cpp.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
            if !handle.is_null() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if handle.is_null() {
            btrace("libil2cpp.so not found");
            return;
        }
        btrace("il2cpp handle ready");
        hachimi.on_dlopen("libil2cpp.so", handle as usize);
        *hachimi.plugins.lock().unwrap() = plugin_loader::load_libraries();
        hook::init(env.get_raw());
        btrace("hooks initialized, finishing");
        btrace("limiter-scan: entering");
        crate::il2cpp::limiter_scan::scan();
        btrace("limiter-scan: exited");
        // Hosts may trigger this before Unity creates its graphics device;
        // SystemInfo.get_graphicsDeviceType() dereferences null in that
        // window, so wait for the first frames before finishing init.
        let hachimi2 = hachimi.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(8));
            // This thread was never attached by the host; the GUI/input init
            // below needs a JNIEnv, so attach it here.
            let attached = crate::android::main::java_vm()
                .and_then(|vm| vm.attach_current_thread().ok());
            btrace("bridge: delayed thread attached");
            btrace("bridge: delayed on_hooking_finished");
            hachimi2.on_hooking_finished();
            btrace("bridge: init finished");
            drop(attached);
        });
    }
}

#[allow(non_snake_case)]
#[no_mangle]
pub extern "C" fn JNI_OnLoad(vm: JavaVM, reserved: *mut c_void) -> jint {
    if vm.get_java_vm_pointer().is_null() {
        // dlopen'ed as a bridge library (no JVM argument): the real
        // initialization happens in uma_android_init()'s thread instead.
        return jni::sys::JNI_VERSION_1_6;
    }
    // Load libunity before the seccomp redirect is active, so the linker
    // maps the real (patched) libunity.so instead of the redirected
    // libunity_orig.so copy.
    integrity::preload_libunity();
    let orig_fn: JniOnLoadFn;
    unsafe {
        let handle = libc::dlopen(LIBRARY_NAME.as_ptr(), libc::RTLD_LAZY);
        if handle.is_null() {
            let err = libc::dlerror();
            let err_str = if err.is_null() {
                "unknown error".to_owned()
            } else {
                std::ffi::CStr::from_ptr(err).to_string_lossy().into_owned()
            };
            error!("Failed to dlopen {}: {}", LIBRARY_NAME.to_str().unwrap_or("?"), err_str);
            return jni::sys::JNI_ERR;
        }

        let sym = libc::dlsym(handle, JNI_ONLOAD_NAME.as_ptr());
        if sym.is_null() {
            error!("Failed to find {} in {}", JNI_ONLOAD_NAME.to_str().unwrap_or("?"), LIBRARY_NAME.to_str().unwrap_or("?"));
            return jni::sys::JNI_ERR;
        }
        orig_fn = std::mem::transmute(sym);
    }

    let vm_ptr = vm.get_java_vm_pointer();
    let vm_for_env = unsafe { JavaVM::from_raw(vm_ptr).unwrap() };
    let mut env = vm_for_env.get_env().unwrap();
    game_impl::check_internal_files_marker(&mut env);

    if !Hachimi::init() {
        return orig_fn(vm, reserved);
    }
    let _ = JAVA_VM.set(vm);
    let hachimi = Hachimi::instance();
    if !hachimi.config.load().android.no_seccomp {
        integrity::install();
    }
    *hachimi.plugins.lock().unwrap() = plugin_loader::load_libraries();
    hook::init(env.get_raw());

    info!("JNI_OnLoad");
    let vm_for_orig = unsafe { JavaVM::from_raw(vm_ptr).unwrap() };
    orig_fn(vm_for_orig, reserved)
}

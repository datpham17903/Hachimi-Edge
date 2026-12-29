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

// Set when this library is loaded as a standalone lib (e.g. libhachimi.so via
// System.loadLibrary) rather than as the game's libmain.so replacement. In that
// mode the game's own libmain.so stays untouched in memory (defeating the 4e06
// guard's libmain integrity check) and the full seccomp redirect is installed
// on the main thread by JNI_OnLoad, so bridge_full_init must not downgrade it to
// the trap logger.
pub(crate) static STANDALONE: AtomicBool = AtomicBool::new(false);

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
/// Called by the tiny libmain proxy on the main thread, before it chains to the
/// real loader, so the seccomp file redirect is active for every thread the
/// guard later spawns. Marks STANDALONE so bridge_full_init won't downgrade the
/// handler to the trap logger.
#[no_mangle]
pub extern "C" fn uma_install_redirect() {
    STANDALONE.store(true, Ordering::SeqCst);
    integrity::install();
}

/// Mark this library as hosted by an external (C) libmain proxy that already
/// armed the seccomp file redirect and owns the SIGSYS handler. Setting
/// STANDALONE makes bridge_full_init skip install_trap_logger so it does NOT
/// replace the proxy's SIGSYS handler (which would break the redirect and let
/// the guard see the real proxy libmain and kill the process). The payload then
/// installs ONLY game hooks (frame_rate + il2cpp + GUI); it never arms its own
/// redirect. Call this before uma_android_init().
#[no_mangle]
pub extern "C" fn uma_set_standalone() {
    STANDALONE.store(true, Ordering::SeqCst);
}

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

/// Constructor entry for approach A: this library is shipped as a separate
/// libhachimi.so and pulled in as a DT_NEEDED dependency of libunity.so, so the
/// game's own lib__4e06__.so stays genuine and passes the guard's integrity
/// scan. DT_NEEDED libraries get their `.init_array` run but NOT `JNI_OnLoad`,
/// so the standalone bootstrap (seccomp redirect for check A + Hachimi init) is
/// kicked off here. It runs on the thread loading libunity during Unity init,
/// before libil2cpp — early enough to arm the redirect before the guard's
/// constructor-time signature check.
#[cfg(target_os = "android")]
#[used]
#[link_section = ".init_array"]
static HACHIMI_CTOR: extern "C" fn() = hachimi_dtneeded_ctor;

#[cfg(target_os = "android")]
extern "C" fn hachimi_dtneeded_ctor() {
    // When shipped AS libmain.so, the game calls JNI_OnLoad, which drives the
    // real libmain path (preload libunity, chain to the genuine loader). The
    // .init_array ctor still fires on dlopen, but it must NOT self-bootstrap
    // here: that ran uma_android_init() (bridge/PASSIVE path) in parallel with
    // JNI_OnLoad's libmain path -> double init -> ~0.3s death. Only the
    // DT_NEEDED/standalone layout (libhachimi.so, no JNI_OnLoad) needs this.
    if integrity::loaded_as_libmain() {
        return;
    }
    // If a JNI_OnLoad already took the standalone path, don't double-init.
    if STANDALONE.swap(true, Ordering::SeqCst) {
        return;
    }
    // Installs the loader hooks (defers seccomp arming to libil2cpp load, for the
    // guard's late raw-syscall scan) AND an inline libc openat hook that redirects
    // base.apk/lib__4e06__ right now, so the genuine guard's EARLY check A (which
    // runs in attachBaseContext, before libil2cpp, via libc openat) reads the
    // pristine files. Early seccomp arming instead killed the process with SIGSYS
    // (ART threads inherit the filter and some block SIGSYS -> fatal).
    // Entry-isolation test: with this marker present, the ctor installs NOTHING --
    // no deferred loader hooks, no payload. The redirect is armed solely by the
    // proxy's explicit uma_install_redirect() -> integrity::install() (a single
    // early, this-thread prctl arm, matching the working reference proxy). This
    // removes the double-arm (deferred loader hook + early install) as a variable.
    if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/NO_PAYLOAD").exists() {
        crate::android::main::btrace("NO_PAYLOAD: ctor inert; proxy install() is the only redirect arm");
        return;
    }
    integrity::install_deferred_for_il2cpp();
    uma_android_init();
}

/// Returns the load base of libunity.so (the mapping at file offset 0), or 0.
#[cfg(target_os = "android")]
fn libunity_base() -> usize {
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        // The guard's seccomp redirect makes the game load libunity as
        // libunity_orig.so, so that is the engine mapping we must write into;
        // fall back to libunity.so. Match the first (r--p 00000000) segment,
        // whose base + vaddr gives the runtime address.
        for name in ["libunity_orig.so", "libunity.so"] {
            for line in maps.lines() {
                // e.g. "6e04e8e000-6e05253000 r--p 00000000 fe:2d 2049225 .../libunity_orig.so"
                if line.contains(name) && line.contains(" r--p 00000000 ") {
                    if let Some(start) = line.split('-').next() {
                        if let Ok(v) = usize::from_str_radix(start.trim(), 16) {
                            return v;
                        }
                    }
                }
            }
        }
    }
    0
}

/// libunity .data offset of UnityEngine.Application.targetFrameRate (found by
/// disassembling the get/set_targetFrameRate thunks).
#[cfg(target_os = "android")]
const TARGET_FPS_GLOBAL_OFFSET: usize = 0x124cd1c;

#[cfg(target_os = "android")]
pub(crate) fn spawn_target_fps_global_writer(target: i32) {
    std::thread::Builder::new()
        .name("hachimi-fps-global".to_owned())
        .spawn(move || {
            // Wait for libunity to be mapped.
            let mut base = 0usize;
            for _ in 0..120 {
                base = libunity_base();
                if base != 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            if base == 0 {
                btrace("GLOBAL_FPS: libunity base not found, abort");
                return;
            }
            let global = (base + TARGET_FPS_GLOBAL_OFFSET) as *mut i32;
            btrace(&format!("GLOBAL_FPS: writer up, base={:#x} global={:p} target={}", base, global, target));
            let mut n = 0u32;
            loop {
                // Read the live target each tick so the GUI fps slider takes
                // effect (it writes Hachimi.target_fps). A plain volatile store
                // into libunity's .data has no thread affinity and patches no
                // .text, so it is both crash- and verifier-safe.
                let want = Hachimi::instance().target_fps.load(Ordering::Relaxed);
                let before = unsafe { std::ptr::read_volatile(global) };
                if want > 0 && before != want {
                    unsafe { std::ptr::write_volatile(global, want) };
                }
                if n < 40 {
                    btrace(&format!("GLOBAL_FPS: before={} want={}", before, want));
                    n += 1;
                }
                std::thread::sleep(Duration::from_millis(8));
            }
        })
        .ok();
}

fn bridge_full_init() {
    std::panic::set_hook(Box::new(|info| {
        btrace(&format!("panic: {}", info));
    }));
    btrace("thread started");
    open_trace_file();
    // In standalone mode the full seccomp redirect was already installed on the
    // main thread by JNI_OnLoad; don't replace its handler with the trap logger.
    if !STANDALONE.load(Ordering::SeqCst) {
        integrity::install_trap_logger();
    }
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
        // Diagnostic: with this marker file present, load Hachimi and the file
        // redirect but install ZERO game hooks (no frame_rate, no il2cpp, no gui).
        // Lets us tell whether the autonomous scanner's clean-exit is triggered by
        // our in-memory code patches (hooks) or by something else (libhachimi's
        // mapping, the seccomp filter, the dormant guard's missing state).
        if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/PASSIVE").exists() {
            btrace("PASSIVE marker present: skipping all game hooks");
            return;
        }
        // Data-only FPS uncap, scanner- and crash-safe: survive like PASSIVE
        // (no on_dlopen, no il2cpp hooks), but poll-WRITE Unity's targetFrameRate
        // global in libunity .data (vaddr 0x124cd1c, found by disassembling
        // get/set_targetFrameRate). The game itself writes this location so the
        // scanner cannot diff it against the file; a plain memory write has no
        // thread affinity and never patches .text.
        if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/GLOBAL_FPS").exists() {
            let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
            btrace(&format!("GLOBAL_FPS marker present: spawning targetFrameRate global writer (target={})", target));
            spawn_target_fps_global_writer(target);
            return;
        }
        // frame_rate::install() hooks ANativeWindow_setFrameRate in libandroid.so,
        // a SYSTEM library that the autonomous scanner (which only hashes the app's
        // own ~21 libs) does not inspect -- so this patch should be invisible to it.
        frame_rate::install();
        // Diagnostic/safe mode: stop before the il2cpp method hooks (which patch
        // libil2cpp.so's .text and DO trip the scanner's clean-exit).
        if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/SKIP_IL2CPP").exists() {
            btrace("SKIP_IL2CPP marker present: frame_rate(anw) only, no il2cpp hooks");
            return;
        }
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
        // limiter_scan is a debug probe that enumerates every il2cpp class and
        // walks raw method/field pointers; it segfaults in this path and isn't
        // needed for the game to run, so it stays disabled.
        // btrace("limiter-scan: entering");
        // crate::il2cpp::limiter_scan::scan();
        // btrace("limiter-scan: exited");
        // Hosts may trigger this before Unity creates its graphics device;
        // SystemInfo.get_graphicsDeviceType() dereferences null in that
        // window, so wait for the first frames before finishing init.
        // FPS-probe modes return from hook::init without il2cpp .text hooks and
        // must stay alive to observe the frame rate; on_hooking_finished installs
        // GUI/input hooks (il2cpp .text) that the scanner kills, so skip it.
        if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/POLL_FPS").exists()
            || std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/INTROSPECT").exists()
        {
            btrace("FPS-probe mode: skipping on_hooking_finished");
            return;
        }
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
    if !integrity::loaded_as_libmain() {
        // Loaded as a standalone library (e.g. libhachimi.so via
        // System.loadLibrary) with a valid JVM. The game's real libmain.so is
        // left in place and bootstraps Unity normally; we never chain to it.
        // Install the file redirect now, on the main thread, so every thread
        // the guard later spawns inherits it, then run the heavy init (il2cpp
        // hooks, frame rate) off a background thread like the bridge path.
        STANDALONE.store(true, Ordering::SeqCst);
        // Prepare the redirect now, but hold the seccomp filter back until
        // libil2cpp.so loads: arming it this early (attachBaseContext) traps the
        // app's Firebase/Crashlytics/DEX boot threads and SIGSYS-loops. The guard
        // that needs defeating lives in il2cpp, so arming at il2cpp-load (TSYNC,
        // all threads) is both safe and in time.
        integrity::install_deferred_for_il2cpp();
        uma_android_init();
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

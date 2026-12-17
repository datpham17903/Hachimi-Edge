//! Unity paces itself through the Android surface frame rate when
//! `QualitySettings.vSyncCount` is > 0, and the Global build strips the
//! vSyncCount setter, so the game sticks to the display rate (60).
//! Intercepting `ANativeWindow_setFrameRate` (an exported C symbol in
//! libandroid.so) lets the requested rate follow hachimi's target instead.
use std::os::raw::{c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::core::Hachimi;

static ORIG_SET_FRAME_RATE: AtomicUsize = AtomicUsize::new(0);

type AnwSetFrameRateFn = extern "C" fn(*mut c_void, f32, c_int) -> c_int;

extern "C" fn hk_anw_set_frame_rate(window: *mut c_void, frame_rate: f32, compat: c_int) -> c_int {
    {
        static PROBE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        if PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
            crate::android::main::btrace(&format!(
                "anw: setFrameRate called rate={} compat={}",
                frame_rate, compat
            ));
        }
    }
    let trampoline = ORIG_SET_FRAME_RATE.load(Ordering::Acquire);
    if trampoline == 0 {
        return 0;
    }
    let orig: AnwSetFrameRateFn = unsafe { std::mem::transmute(trampoline) };
    let target = Hachimi::instance().target_fps.load(std::sync::atomic::Ordering::Relaxed);
    let rate = if target > 0 { target as f32 } else { frame_rate };
    if rate != frame_rate {
        crate::android::main::btrace(&format!("anw: setFrameRate override {} -> {}", frame_rate, rate));
    }
    unsafe { orig(window, rate, compat) }
}

pub fn install() {
    unsafe {
        let lib = libc::dlopen(c"libandroid.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
        if lib.is_null() {
            crate::android::main::btrace("anw: dlopen libandroid.so failed");
            return;
        }
        let sym = libc::dlsym(lib, c"ANativeWindow_setFrameRate".as_ptr());
        if sym.is_null() {
            crate::android::main::btrace("anw: ANativeWindow_setFrameRate not found");
            return;
        }
        let trampoline =
            Hachimi::instance().interceptor.hook(sym as usize, hk_anw_set_frame_rate as usize);
        match trampoline {
            Ok(t) => {
                ORIG_SET_FRAME_RATE.store(t, Ordering::Release);
                crate::android::main::btrace(&format!("anw: hooked ANativeWindow_setFrameRate @ {:#x}", sym as usize));
            }
            Err(e) => crate::android::main::btrace(&format!("anw: hook failed: {}", e)),
        }
    }
}
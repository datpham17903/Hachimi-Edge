//! Verifier-safe FPS uncap (no libil2cpp/libunity .text patches).
//!
//! The guard kills the process on any libil2cpp `.text` change, so hachimi's
//! frame-rate hooks are unusable in GUI-only mode. Instead we resolve Unity's
//! frame-rate icalls and *call* them (il2cpp CALLS are allowed; only code
//! patches are detected), re-applying the target each tick like the reference
//! `uma_bridge` `fps_tick`. Pairs with render_hook's `eglSwapInterval(0)` which
//! drops the EGL vsync cap so the raised target can actually be reached.
//!
//! Calling `set_targetFrameRate` from this attached background thread is proven
//! to work on Global (read-back confirms the value holds); it is a plain icall
//! with no main-thread affinity. `set_vSyncCount` is resolved via the class
//! method (the icall is not registered in this build) and only called when
//! resolution succeeds.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::core::Hachimi;
use crate::il2cpp::api::{il2cpp_domain_get, il2cpp_resolve_icall, il2cpp_thread_attach};
use crate::il2cpp::symbols::{get_assembly_image, get_class, get_method_addr, Thread};

type GetIntFn = extern "C" fn() -> i32;
type SetIntFn = extern "C" fn(i32);

static STARTED: AtomicUsize = AtomicUsize::new(0);
static SET_TFR_ADDR: AtomicUsize = AtomicUsize::new(0);

fn btrace(s: &str) {
    crate::android::main::btrace(s);
}

/// Runs on the Unity MAIN thread (posted through the sync context). Calling
/// `set_targetFrameRate` here — not from a background thread — is what lets
/// Unity propagate the new rate down to the Android surface
/// (`ANativeWindow_setFrameRate`), which actually lifts the 60 Hz display cap.
/// Must be a non-capturing `fn()` so it can be scheduled as a delegate.
fn apply_fps_on_main() {
    let addr = SET_TFR_ADDR.load(Ordering::Relaxed);
    if addr == 0 {
        return;
    }
    let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
    if target <= 0 {
        return;
    }
    let set_tfr: SetIntFn = unsafe { std::mem::transmute(addr) };
    set_tfr(target);
}

pub fn install() {
    if STARTED.swap(1, Ordering::AcqRel) != 0 {
        return;
    }
    std::thread::Builder::new()
        .name("hachimi-fps-safe".to_owned())
        .spawn(run)
        .ok();
}

fn resolve() -> (usize, usize, usize, usize) {
    let set_tfr = unsafe {
        il2cpp_resolve_icall(c"UnityEngine.Application::set_targetFrameRate(System.Int32)".as_ptr())
    } as usize;
    let get_tfr = unsafe {
        il2cpp_resolve_icall(c"UnityEngine.Application::get_targetFrameRate".as_ptr())
    } as usize;
    // vSyncCount: try the icall registration first (QualitySettings::init uses
    // this exact signature), then the managed method pointer as a fallback.
    let set_vsc_icall = unsafe {
        il2cpp_resolve_icall(c"UnityEngine.QualitySettings::set_vSyncCount(System.Int32)".as_ptr())
    } as usize;
    let get_vsc_icall = unsafe {
        il2cpp_resolve_icall(c"UnityEngine.QualitySettings::get_vSyncCount".as_ptr())
    } as usize;
    let img_res = get_assembly_image(c"UnityEngine.CoreModule.dll");
    let img_ok = img_res.is_ok();
    let (mut set_vsc_m, mut get_vsc_m, mut cls_ok) = (0usize, 0usize, false);
    if let Ok(img) = img_res {
        if let Ok(qs) = get_class(img, c"UnityEngine", c"QualitySettings") {
            cls_ok = true;
            set_vsc_m = get_method_addr(qs, c"set_vSyncCount", 1);
            get_vsc_m = get_method_addr(qs, c"get_vSyncCount", 0);
        }
    }
    btrace(&format!(
        "fps_safe/vsync: set_icall={:#x} get_icall={:#x} img={} cls={} set_m={:#x} get_m={:#x}",
        set_vsc_icall, get_vsc_icall, img_ok, cls_ok, set_vsc_m, get_vsc_m
    ));
    let set_vsc = if set_vsc_icall != 0 { set_vsc_icall } else { set_vsc_m };
    let get_vsc = if get_vsc_icall != 0 { get_vsc_icall } else { get_vsc_m };
    (set_tfr, get_tfr, set_vsc, get_vsc)
}

fn run() {
    let (mut set_tfr, mut get_tfr, mut set_vsc, mut get_vsc) = (0usize, 0usize, 0usize, 0usize);
    for _ in 0..60 {
        let r = resolve();
        set_tfr = r.0;
        get_tfr = r.1;
        set_vsc = r.2;
        get_vsc = r.3;
        if set_tfr != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    btrace(&format!(
        "fps_safe: set_tfr={:#x} get_tfr={:#x} set_vsc={:#x} get_vsc={:#x}",
        set_tfr, get_tfr, set_vsc, get_vsc
    ));
    if set_tfr == 0 {
        btrace("fps_safe: set_targetFrameRate unresolved, aborting");
        return;
    }

    // Attach to the runtime so the il2cpp calls are valid on this thread.
    unsafe {
        let dom = il2cpp_domain_get();
        if !dom.is_null() {
            il2cpp_thread_attach(dom);
        }
    }

    SET_TFR_ADDR.store(set_tfr, Ordering::Relaxed);
    let get_tfr_fn: Option<GetIntFn> =
        if get_tfr != 0 { Some(unsafe { std::mem::transmute(get_tfr) }) } else { None };
    // vSyncCount is stripped from the Global build's metadata (both resolve to
    // 0), so it can't be driven. The working lever is set_targetFrameRate run on
    // the main thread via apply_fps_on_main.
    let _ = (set_vsc, get_vsc);

    let mut probe = 0u32;
    loop {
        let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
        if target > 0 {
            // Post the setter onto the Unity main thread (same pattern the GUI
            // uses). Unity drains the sync context each frame, so no engine hook
            // is needed, and the main-thread call propagates the rate to the
            // surface the way a background-thread call does not.
            if !Thread::attached_threads().is_empty() {
                Thread::main_thread().schedule(apply_fps_on_main);
            }
            if probe < 12 {
                probe += 1;
                let rb = get_tfr_fn.map(|f| f()).unwrap_or(-999);
                btrace(&format!(
                    "fps_safe: scheduled set_tfr({}) on main; readback_tfr={}",
                    target, rb
                ));
            }
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
}

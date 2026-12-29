use std::sync::{atomic};

use crate::{core::Hachimi, il2cpp::{api::il2cpp_resolve_icall, symbols::get_method_addr, types::*}};

type SetTargetFrameRateFn = extern "C" fn(value: i32);

// The game pins itself to vsync via QualitySettings.vSyncCount, which Unity
// honors over Application.targetFrameRate — hooking only the frame rate
// leaves the game at the display refresh (60). Force vsync off whenever
// hachimi controls fps. (Same mechanism as the reference uma_bridge:
// get/set_targetFrameRate + get/set_vSyncCount + fps_tick.)
type SetVSyncCountFn = extern "C" fn(value: i32);
pub extern "C" fn set_vSyncCount(mut value: i32) {
    {
        static PROBE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        if PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
            crate::android::main::btrace(&format!("app: set_vSyncCount called value={}", value));
        }
    }
    let target_fps = Hachimi::instance().target_fps.load(atomic::Ordering::Relaxed);
    if target_fps != -1 {
        value = 0;
    }
    // The hook may be uninstalled (method lookup failed): skip the orig call
    // instead of calling a null trampoline.
    let trampoline =
        Hachimi::instance().interceptor.get_trampoline_addr(set_vSyncCount as *const () as usize);
    if trampoline != 0 {
        let orig_fn: SetVSyncCountFn = unsafe { std::mem::transmute(trampoline) };
        orig_fn(value);
    }
}

pub extern "C" fn set_targetFrameRate(mut value: i32) {
    {
        static PROBE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        if PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
            crate::android::main::btrace(&format!("app: set_targetFrameRate called value={}", value));
        }
    }
    #[cfg(target_os = "windows")]
    LAST_GAME_FPS.store(value, atomic::Ordering::Relaxed);

    let hachimi = Hachimi::instance();
    let target_fps = hachimi.target_fps.load(atomic::Ordering::Relaxed);
    if target_fps != -1 {
        value = target_fps;
    }
    #[cfg(target_os = "windows")]
    {
        let unfocused_fps = hachimi.target_fps_unfocused.load(atomic::Ordering::Relaxed);
        if unfocused_fps != -1 && crate::windows::wnd_hook::window_unfocused() {
            value = unfocused_fps;
        }
    }
    // The hook may not be installed (GUI-only / no_il2cpp_hook mode): the GUI's
    // fps slider calls this fn directly, so a null trampoline would crash. Skip
    // the orig call when unhooked; the global-writer applies the rate instead.
    let trampoline =
        Hachimi::instance().interceptor.get_trampoline_addr(set_targetFrameRate as *const () as usize);
    if trampoline != 0 {
        let orig: SetTargetFrameRateFn = unsafe { std::mem::transmute(trampoline) };
        orig(value);
    }
    {
        // Verify Unity actually holds our value: read the target back.
        static RB_PROBE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        if RB_PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
            let get_addr = unsafe {
                il2cpp_resolve_icall(c"UnityEngine.Application::get_targetFrameRate".as_ptr())
                    as usize
            };
            if get_addr != 0 {
                let get_fn: extern "C" fn() -> i32 = unsafe { std::mem::transmute(get_addr) };
                crate::android::main::btrace(&format!(
                    "app: targetFrameRate fwd={} readback={}",
                    value,
                    unsafe { get_fn() }
                ));
            }
        }
    }
}

#[cfg(target_os = "windows")]
static LAST_GAME_FPS: atomic::AtomicI32 = atomic::AtomicI32::new(-1);

#[cfg(target_os = "windows")]
pub fn current_effective_frame_rate() -> i32 {
    let hachimi = Hachimi::instance();
    let target_fps = hachimi.target_fps.load(atomic::Ordering::Relaxed);
    let unfocused_fps = hachimi.target_fps_unfocused.load(atomic::Ordering::Relaxed);
    if unfocused_fps != -1 && crate::windows::wnd_hook::window_unfocused() {
        unfocused_fps
    } else if target_fps != -1 {
        target_fps
    } else {
        LAST_GAME_FPS.load(atomic::Ordering::Relaxed)
    }
}

#[cfg(target_os = "windows")]
pub fn poke_target_frame_rate() {
    let value = current_effective_frame_rate();
    set_targetFrameRate(value);
}

#[cfg(target_os = "windows")]
type OpenURLFn = extern "C" fn(il2cpp_url:*mut Il2CppString);
#[cfg(target_os = "windows")]
pub extern "C" fn OpenURL(url: *mut Il2CppString){
    if !crate::windows::webview::open(url){
        get_orig_fn!(OpenURL, OpenURLFn)(url);
    }
}

static mut GET_PERSISTENTDATAPATH_ADDR: usize = 0;
impl_addr_wrapper_fn!(get_persistentDataPath, GET_PERSISTENTDATAPATH_ADDR, *mut Il2CppString,);

#[cfg(target_os = "android")]
static mut OPENURL_ADDR: usize = 0;
#[cfg(target_os = "android")]
impl_addr_wrapper_fn!(OpenURL, OPENURL_ADDR, (), url: *mut Il2CppString);

static mut GET_SYSTEMLANGUAGE_ADDR: usize = 0;
impl_addr_wrapper_fn!(systemLanguage, GET_SYSTEMLANGUAGE_ADDR, i32, );

pub fn init(UnityEngine_CoreModule: *const Il2CppImage) {
    get_class_or_return!(UnityEngine_CoreModule, UnityEngine, Application);

    let set_targetFrameRate_addr = il2cpp_resolve_icall(
        c"UnityEngine.Application::set_targetFrameRate(System.Int32)".as_ptr()
    );
    crate::android::main::btrace(&format!(
        "app: set_targetFrameRate icall @ {:#x}",
        set_targetFrameRate_addr as usize
    ));
    new_hook!(set_targetFrameRate_addr, set_targetFrameRate);

    // set_vSyncCount is a plain C# method, not an icall — resolve via method.
    get_class_or_return!(UnityEngine_CoreModule, UnityEngine, QualitySettings);
    {
        // il2cpp symbols are resolved lazily at runtime (not dynsym exports),
        // so go through hachimi's api module, not a direct extern declaration.
        let mut iter: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut m = unsafe { crate::il2cpp::api::il2cpp_class_get_methods(QualitySettings, &mut iter) };
        let mut count = 0;
        while !m.is_null() && count < 40 {
            let s = unsafe { std::ffi::CStr::from_ptr((*m).name) }.to_string_lossy().into_owned();
            crate::android::main::btrace(&format!("app: QualitySettings method: {}", s));
            m = unsafe { crate::il2cpp::api::il2cpp_class_get_methods(QualitySettings, &mut iter) };
            count += 1;
        }
        crate::android::main::btrace(&format!("app: QualitySettings methods counted: {}", count));
        let mut iter3: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut f = unsafe { crate::il2cpp::api::il2cpp_class_get_fields(QualitySettings, &mut iter3) };
        let mut fc = 0;
        while !f.is_null() && fc < 40 {
            let nm = unsafe { crate::il2cpp::api::il2cpp_field_get_name(f) };
            if !nm.is_null() {
                let s = unsafe { std::ffi::CStr::from_ptr(nm) }.to_string_lossy().into_owned();
                crate::android::main::btrace(&format!("app: QualitySettings field: {}", s));
            }
            f = unsafe { crate::il2cpp::api::il2cpp_class_get_fields(QualitySettings, &mut iter3) };
            fc += 1;
        }
        crate::android::main::btrace(&format!("app: QualitySettings fields counted: {}", fc));
        // Control: the same iteration over Application (known-good hooks).
        let mut iter2: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut m2 = unsafe { crate::il2cpp::api::il2cpp_class_get_methods(Application, &mut iter2) };
        let mut n2 = 0;
        while !m2.is_null() && n2 < 5 {
            let s = unsafe { std::ffi::CStr::from_ptr((*m2).name) }.to_string_lossy().into_owned();
            crate::android::main::btrace(&format!("app: Application method sample: {}", s));
            m2 = unsafe { crate::il2cpp::api::il2cpp_class_get_methods(Application, &mut iter2) };
            n2 += 1;
        }
        crate::android::main::btrace(&format!("app: Application methods sampled: {}", n2));
    }
    let vsync_addr = get_method_addr(QualitySettings, c"set_vSyncCount", 1);
    crate::android::main::btrace(&format!(
        "app: set_vSyncCount method @ {:#x}",
        vsync_addr as usize
    ));
    new_hook!(vsync_addr, set_vSyncCount);

    // The game may set vsync/target rate before the hook installs: re-apply
    // our values a few times after init so the cap sticks.
    let target_fps = Hachimi::instance().target_fps.load(atomic::Ordering::Relaxed);
    if target_fps != -1 {
        for delay_secs in [1u64, 4, 10] {
            std::thread::Builder::new()
                .name("hachimi-fps-poke".to_owned())
                .spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(delay_secs));
                    set_vSyncCount(0);
                    set_targetFrameRate(target_fps);
                })
                .ok();
        }
    }

    #[cfg(target_os = "windows")]
    {
        let openurl_addr = get_method_addr(Application, c"OpenURL", 1);
        new_hook!(openurl_addr, OpenURL);
    }

    unsafe {
        GET_PERSISTENTDATAPATH_ADDR = get_method_addr(Application, c"get_persistentDataPath", 0);
        #[cfg(target_os = "android")]
        {
            OPENURL_ADDR = get_method_addr(Application, c"OpenURL", 1);
        }
        GET_SYSTEMLANGUAGE_ADDR = il2cpp_resolve_icall(c"UnityEngine.Application::get_systemLanguage()".as_ptr());
    }
}

use std::sync::atomic;

use crate::{core::Hachimi, il2cpp::{api::il2cpp_resolve_icall, types::*}};

type SetVSyncCountFn = extern "C" fn(value: i32);
pub extern "C" fn set_vSyncCount(mut value: i32) {
    let vsync_count = Hachimi::instance().vsync_count.load(atomic::Ordering::Relaxed);
    if vsync_count != -1 {
        value = vsync_count;
    }
    // May be called by the GUI vsync toggle while unhooked (GUI-only mode);
    // skip the orig call rather than jumping through a null trampoline.
    let trampoline =
        Hachimi::instance().interceptor.get_trampoline_addr(set_vSyncCount as *const () as usize);
    if trampoline != 0 {
        let orig: SetVSyncCountFn = unsafe { std::mem::transmute(trampoline) };
        orig(value);
    }
}

pub fn init(_UnityEngine_CoreModule: *const Il2CppImage) {
    let set_vSyncCount_addr = il2cpp_resolve_icall(
        c"UnityEngine.QualitySettings::set_vSyncCount(System.Int32)".as_ptr()
    );

    new_hook!(set_vSyncCount_addr, set_vSyncCount);
}
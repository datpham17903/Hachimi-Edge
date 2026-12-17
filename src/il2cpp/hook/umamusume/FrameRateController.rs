//! The Global build caps the game loop at 60 through
//! `Gallop.FrameRateController` (a SortedList of layer -> Int32 frame rates);
//! overriding `Application.targetFrameRate` does not touch it. Rewriting the
//! controller's reads/overrides makes hachimi's `target_fps` the real cap.
use std::os::raw::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::{
    core::Hachimi,
    il2cpp::{symbols::get_method_addr, types::*},
};

type GetLayerFrameRateFn = extern "C" fn(*mut c_void, i32) -> i32;
type OverrideFn = extern "C" fn(*mut c_void, i32);
type PlainFn = extern "C" fn(*mut c_void);

fn probe(what: &str, value: i32) {
    static PROBE: AtomicU32 = AtomicU32::new(0);
    if PROBE.fetch_add(1, Ordering::Relaxed) < 12 {
        crate::android::main::btrace(&format!("frc: {} {}", what, value));
    }
}

extern "C" fn hk_get_layer_frame_rate(this: *mut c_void, layer: i32) -> i32 {
    let orig = get_orig_fn!(hk_get_layer_frame_rate, GetLayerFrameRateFn);
    let r = orig(this, layer);
    probe(&format!("GetLayerFrameRate layer={} ->", layer), r);
    let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
    if target > 0 {
        return target;
    }
    r
}

extern "C" fn hk_override_by_normal(this: *mut c_void, value: i32) {
    let orig = get_orig_fn!(hk_override_by_normal, OverrideFn);
    probe(&format!("OverrideByNormal value={} ->", value), value);
    let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
    orig(this, if target > 0 { target } else { value });
}

extern "C" fn hk_override_by_max(this: *mut c_void, value: i32) {
    let orig = get_orig_fn!(hk_override_by_max, OverrideFn);
    probe(&format!("OverrideByMax value={} ->", value), value);
    let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
    orig(this, if target > 0 { target } else { value });
}

extern "C" fn hk_reflection_frame_rate(this: *mut c_void) {
    let orig = get_orig_fn!(hk_reflection_frame_rate, PlainFn);
    let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
    probe("ReflectionFrameRate target=", target);
    orig(this);
}

pub fn init(umamusume: *const Il2CppImage) {
    get_class_or_return!(umamusume, Gallop, FrameRateController);
    let addr = get_method_addr(FrameRateController, c"GetLayerFrameRate", 1);
    new_hook!(addr, hk_get_layer_frame_rate);
    let addr = get_method_addr(FrameRateController, c"OverrideByNormalFrameRate", 1);
    new_hook!(addr, hk_override_by_normal);
    let addr = get_method_addr(FrameRateController, c"OverrideByMaxFrameRate", 1);
    new_hook!(addr, hk_override_by_max);
    let addr = get_method_addr(FrameRateController, c"ReflectionFrameRate", 0);
    new_hook!(addr, hk_reflection_frame_rate);
}
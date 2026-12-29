//! Verifier-safe FPS uncap ABOVE 60 on Global (no libil2cpp `.text` patches).
//!
//! The Global build paces the game loop through `Gallop.FrameRateController`
//! (a layer -> fps table), NOT `Application.targetFrameRate`; the effective rate
//! is `min(targetFrameRate, controller)`, so `fps_safe` (set_targetFrameRate)
//! alone caps at 60 (the controller's value). hachimi's normal fix HOOKS the
//! controller's methods — a libil2cpp `.text` patch, which Check B kills.
//!
//! Here we instead CALL the controller's own `OverrideByNormalFrameRate` /
//! `OverrideByMaxFrameRate` and then `ReflectionFrameRate` (il2cpp calls are
//! allowed; only code patches are detected), re-asserting hachimi's `target_fps`
//! each tick on the Unity main thread. These are the exact methods hachimi's
//! hook rewrites, so calling them with the target has the same effect without
//! touching code. Pairs with `fps_safe`: both the controller and
//! targetFrameRate must be raised to exceed 60.

use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use crate::core::Hachimi;
use crate::il2cpp::api::{
    il2cpp_class_get_type, il2cpp_domain_get, il2cpp_field_get_name, il2cpp_field_get_offset,
    il2cpp_field_get_type, il2cpp_object_get_class, il2cpp_resolve_icall, il2cpp_thread_attach,
    il2cpp_type_get_name, il2cpp_type_get_object,
};
use crate::il2cpp::symbols::{
    get_assembly_image, get_class, get_field_from_name, get_field_object_value, get_field_value,
    get_method_addr, Array, FieldsIter, SingletonLike, Thread,
};
use crate::il2cpp::types::*;

/// Read the `_frameRateOverride` SortedList's `values` (int[]) + `_size`.
/// `keys`/`values` are standard `SortedList<K,V>` backing arrays.
fn override_values(inst: *mut Il2CppObject) -> Option<(Array<i32>, i32)> {
    let frc_cls = FRC_CLASS.load(Ordering::Relaxed) as *mut Il2CppClass;
    if frc_cls.is_null() {
        return None;
    }
    let f_override = get_field_from_name(frc_cls, c"_frameRateOverride");
    if f_override.is_null() {
        return None;
    }
    let sl = get_field_object_value::<Il2CppObject>(inst, f_override);
    if sl.is_null() {
        return None;
    }
    let sl_cls = il2cpp_object_get_class(sl);
    let f_size = get_field_from_name(sl_cls, c"_size");
    let f_values = get_field_from_name(sl_cls, c"values");
    if f_size.is_null() || f_values.is_null() {
        return None;
    }
    let size = get_field_value::<i32>(sl, f_size);
    let values_arr = get_field_object_value::<Il2CppArray>(sl, f_values);
    if values_arr.is_null() {
        return None;
    }
    Some((Array::<i32>::from(values_arr), size))
}

fn cstr(p: *const std::os::raw::c_char) -> String {
    if p.is_null() {
        return String::from("<null>");
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// One-time dump of FrameRateController's layout + current layer rates so we can
/// design the data-only rewrite (which field holds the layer -> fps table).
fn dump_once(inst: *mut Il2CppObject) {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    let cls = FRC_CLASS.load(Ordering::Relaxed) as *mut Il2CppClass;
    if cls.is_null() {
        return;
    }
    for field in FieldsIter::new(cls) {
        let name = cstr(unsafe { il2cpp_field_get_name(field) });
        let off = unsafe { il2cpp_field_get_offset(field) };
        let ty = unsafe { il2cpp_field_get_type(field) };
        let tyname = if ty.is_null() {
            String::from("<null>")
        } else {
            cstr(unsafe { il2cpp_type_get_name(ty) })
        };
        btrace(&format!("frc/field: {} off={:#x} type={}", name, off, tyname));
    }
    let gl = GET_LAYER_ADDR.load(Ordering::Relaxed);
    if gl != 0 {
        let f: GetLayerFn = unsafe { std::mem::transmute(gl) };
        for layer in 0..14 {
            btrace(&format!("frc/layer {} = {}", layer, f(inst, layer)));
        }
    }

    // Dump the SortedList itself: its fields, then its live key/value entries.
    let f_override = get_field_from_name(cls, c"_frameRateOverride");
    if !f_override.is_null() {
        let sl = get_field_object_value::<Il2CppObject>(inst, f_override);
        if sl.is_null() {
            btrace("frc/sortedlist: null (no overrides active)");
        } else {
            let sl_cls = il2cpp_object_get_class(sl);
            for field in FieldsIter::new(sl_cls) {
                let name = cstr(unsafe { il2cpp_field_get_name(field) });
                let off = unsafe { il2cpp_field_get_offset(field) };
                btrace(&format!("frc/sl.field: {} off={:#x}", name, off));
            }
            let f_size = get_field_from_name(sl_cls, c"_size");
            let f_keys = get_field_from_name(sl_cls, c"keys");
            let f_values = get_field_from_name(sl_cls, c"values");
            let size = if f_size.is_null() {
                -1
            } else {
                get_field_value::<i32>(sl, f_size)
            };
            btrace(&format!(
                "frc/sl: size={} keys_null={} values_null={}",
                size,
                f_keys.is_null(),
                f_values.is_null()
            ));
            if !f_keys.is_null() && !f_values.is_null() && size > 0 {
                let keys_arr = get_field_object_value::<Il2CppArray>(sl, f_keys);
                let values_arr = get_field_object_value::<Il2CppArray>(sl, f_values);
                if !keys_arr.is_null() && !values_arr.is_null() {
                    let keys = Array::<i32>::from(keys_arr);
                    let values = Array::<i32>::from(values_arr);
                    let ks = unsafe { keys.as_slice() };
                    let vs = unsafe { values.as_slice() };
                    let n = (size as usize).min(ks.len()).min(vs.len());
                    for i in 0..n {
                        btrace(&format!("frc/sl[{}]: layer={} fps={}", i, ks[i], vs[i]));
                    }
                }
            }
        }
    }
}

type OverrideFn = extern "C" fn(this: *mut Il2CppObject, value: i32);
type PlainFn = extern "C" fn(this: *mut Il2CppObject);
type GetLayerFn = extern "C" fn(this: *mut Il2CppObject, layer: i32) -> i32;
type FindObjectsFn =
    extern "C" fn(type_: *mut Il2CppObject, include_inactive: bool) -> *mut Il2CppArray;

static STARTED: AtomicUsize = AtomicUsize::new(0);
static FRC_CLASS: AtomicUsize = AtomicUsize::new(0);
static HAS_SINGLETON: AtomicUsize = AtomicUsize::new(0);
static OVERRIDE_MAX_ADDR: AtomicUsize = AtomicUsize::new(0);
static OVERRIDE_NORMAL_ADDR: AtomicUsize = AtomicUsize::new(0);
static REFLECTION_ADDR: AtomicUsize = AtomicUsize::new(0);
static GET_LAYER_ADDR: AtomicUsize = AtomicUsize::new(0);
static FIND_OBJECTS_ADDR: AtomicUsize = AtomicUsize::new(0);

fn btrace(s: &str) {
    crate::android::main::btrace(s);
}

/// Resolve the live FrameRateController instance. Prefer the singleton
/// `get_Instance` accessor; fall back to `FindObjectsOfType` if the class is a
/// MonoBehaviour without one.
fn get_instance() -> *mut Il2CppObject {
    let cls = FRC_CLASS.load(Ordering::Relaxed) as *mut Il2CppClass;
    if cls.is_null() {
        return std::ptr::null_mut();
    }
    if HAS_SINGLETON.load(Ordering::Relaxed) == 1 {
        if let Some(s) = SingletonLike::new(cls) {
            return s.instance();
        }
    }
    // FindObjectsOfType fallback.
    let find_addr = FIND_OBJECTS_ADDR.load(Ordering::Relaxed);
    if find_addr == 0 {
        return std::ptr::null_mut();
    }
    let ty = il2cpp_class_get_type(cls);
    if ty.is_null() {
        return std::ptr::null_mut();
    }
    let type_obj = il2cpp_type_get_object(ty);
    if type_obj.is_null() {
        return std::ptr::null_mut();
    }
    let find: FindObjectsFn = unsafe { std::mem::transmute(find_addr) };
    let arr = find(type_obj, true);
    if arr.is_null() {
        return std::ptr::null_mut();
    }
    let items = Array::<*mut Il2CppObject>::from(arr);
    unsafe { items.as_slice() }
        .iter()
        .copied()
        .find(|p| !p.is_null())
        .unwrap_or(std::ptr::null_mut())
}

/// Runs on the Unity main thread (posted through the sync context, like
/// `fps_safe`). Must be a non-capturing `fn()` so it can be scheduled.
fn apply_on_main() {
    let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
    if target <= 0 {
        return;
    }
    let inst = get_instance();
    if inst.is_null() {
        return;
    }
    dump_once(inst);

    let on = OVERRIDE_NORMAL_ADDR.load(Ordering::Relaxed);
    let om = OVERRIDE_MAX_ADDR.load(Ordering::Relaxed);
    let rf = REFLECTION_ADDR.load(Ordering::Relaxed);
    // (1) Create/refresh the override entries via the game's own setters.
    if on != 0 {
        let f: OverrideFn = unsafe { std::mem::transmute(on) };
        f(inst, target);
    }
    if om != 0 {
        let f: OverrideFn = unsafe { std::mem::transmute(om) };
        f(inst, target);
    }
    // (2) Raise EVERY layer in the SortedList to the target, so the effective
    // rate (min over active layers) becomes the target instead of being pinned
    // by the lowest layer. This is the data-only equivalent of hachimi's
    // GetLayerFrameRate hook.
    if let Some((values, size)) = override_values(inst) {
        let vs = unsafe { values.as_slice() };
        let n = (size.max(0) as usize).min(vs.len());
        for v in vs.iter_mut().take(n) {
            if *v < target {
                *v = target;
            }
        }
    }
    // (3) Apply the recomputed rate to the engine.
    if rf != 0 {
        let f: PlainFn = unsafe { std::mem::transmute(rf) };
        f(inst);
    }

    // Diagnostic: read the controller's layer 0 value back a few times so we can
    // confirm the override took (compare against the measured swap rate).
    static PROBE: AtomicU32 = AtomicU32::new(0);
    let n = PROBE.fetch_add(1, Ordering::Relaxed);
    if n < 10 {
        let gl = GET_LAYER_ADDR.load(Ordering::Relaxed);
        let v = if gl != 0 {
            let f: GetLayerFn = unsafe { std::mem::transmute(gl) };
            f(inst, 0)
        } else {
            -1
        };
        btrace(&format!(
            "fps_frc: applied target={} inst={:p} GetLayerFrameRate(0)={}",
            target, inst, v
        ));
    }
}

pub fn install() {
    if STARTED.swap(1, Ordering::AcqRel) != 0 {
        return;
    }
    std::thread::Builder::new()
        .name("hachimi-fps-frc".to_owned())
        .spawn(run)
        .ok();
}

fn resolve() -> bool {
    let uma = match get_assembly_image(c"umamusume.dll") {
        Ok(i) => i,
        Err(_) => return false,
    };
    let frc = match get_class(uma, c"Gallop", c"FrameRateController") {
        Ok(c) => c,
        Err(_) => return false,
    };
    let get_layer = get_method_addr(frc, c"GetLayerFrameRate", 1);
    let ov_normal = get_method_addr(frc, c"OverrideByNormalFrameRate", 1);
    let ov_max = get_method_addr(frc, c"OverrideByMaxFrameRate", 1);
    let reflection = get_method_addr(frc, c"ReflectionFrameRate", 0);

    let has_singleton = SingletonLike::new(frc).is_some();
    let find = unsafe {
        il2cpp_resolve_icall(
            c"UnityEngine.Object::FindObjectsOfType(System.Type,System.Boolean)".as_ptr(),
        )
    } as usize;

    btrace(&format!(
        "fps_frc/resolve: get_layer={:#x} ov_normal={:#x} ov_max={:#x} reflection={:#x} singleton={} find={:#x}",
        get_layer, ov_normal, ov_max, reflection, has_singleton, find
    ));

    // Need at least the override/reflection path to drive the rate up.
    if ov_max == 0 && ov_normal == 0 {
        return false;
    }

    FRC_CLASS.store(frc as usize, Ordering::Relaxed);
    HAS_SINGLETON.store(has_singleton as usize, Ordering::Relaxed);
    OVERRIDE_MAX_ADDR.store(ov_max, Ordering::Relaxed);
    OVERRIDE_NORMAL_ADDR.store(ov_normal, Ordering::Relaxed);
    REFLECTION_ADDR.store(reflection, Ordering::Relaxed);
    GET_LAYER_ADDR.store(get_layer, Ordering::Relaxed);
    FIND_OBJECTS_ADDR.store(find, Ordering::Relaxed);
    true
}

fn run() {
    let mut ok = false;
    for _ in 0..60 {
        if resolve() {
            ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    btrace(&format!("fps_frc: resolve ok={}", ok));
    if !ok {
        return;
    }

    // Attach so the il2cpp scheduling call below is valid on this thread.
    unsafe {
        let dom = il2cpp_domain_get();
        if !dom.is_null() {
            il2cpp_thread_attach(dom);
        }
    }

    loop {
        if Hachimi::instance().target_fps.load(Ordering::Relaxed) > 0
            && !Thread::attached_threads().is_empty()
        {
            Thread::main_thread().schedule(apply_on_main);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

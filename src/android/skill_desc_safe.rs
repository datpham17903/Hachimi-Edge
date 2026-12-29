//! Verifier-safe "Skill data descriptions" for GUI-only (`no_il2cpp_hook`) mode.
//!
//! Hachimi's normal skill_data_desc feature injects the detailed descriptions by
//! rewriting the master-DB `text_data` query (a libil2cpp `.text` hook); the
//! Global anti-tamper guard (Check B) kills the process on any such patch. Here
//! we reproduce it with il2cpp *calls* only (calls are allowed; only code
//! patches are detected), the way the reference `uma_bridge` drives its UI:
//!
//!   * once, read the detailed descriptions out of `master.mdb` — on Global the
//!     managed `Connection.Open` needs no decryption key (see `sql.rs`: the key
//!     auto-unlock is JP-only), so a plain il2cpp call reads it;
//!   * every tick, `Object.FindObjectsOfType(PartsSingleModeSkillListItem)` and,
//!     for each live row, set its `_descText` to the detailed description
//!     (`TextDataQuery::get_skill_desc`) and best-fit it to the row.
//!
//! Everything that touches il2cpp objects runs on the Unity main thread (posted
//! through the sync context, like `fps_safe`), so the calls are valid there.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use crate::core::Hachimi;
use crate::il2cpp::api::{
    il2cpp_class_get_type, il2cpp_domain_get, il2cpp_resolve_icall, il2cpp_thread_attach,
    il2cpp_type_get_object,
};
use crate::il2cpp::hook::LibNative_Runtime::Sqlite3::{Connection, Query};
use crate::il2cpp::sql::TextDataQuery;
use crate::il2cpp::symbols::{
    find_nested_class, get_assembly_image, get_class, get_field_from_name, get_field_object_value,
    get_method_addr, Array, Thread,
};
use crate::il2cpp::types::*;

static STARTED: AtomicUsize = AtomicUsize::new(0);
static LOADED: AtomicBool = AtomicBool::new(false);

static SKILL_CLASS: AtomicUsize = AtomicUsize::new(0);
static INFO_FIELD: AtomicUsize = AtomicUsize::new(0);
static DESCTEXT_FIELD: AtomicUsize = AtomicUsize::new(0);
static GET_ID_ADDR: AtomicUsize = AtomicUsize::new(0);
static FIND_OBJECTS_ADDR: AtomicUsize = AtomicUsize::new(0);
static SET_TEXT_ADDR: AtomicUsize = AtomicUsize::new(0);
static GET_FONTSIZE_ADDR: AtomicUsize = AtomicUsize::new(0);
static SET_BEST_FIT_ADDR: AtomicUsize = AtomicUsize::new(0);
static SET_BEST_FIT_MIN_ADDR: AtomicUsize = AtomicUsize::new(0);
static SET_BEST_FIT_MAX_ADDR: AtomicUsize = AtomicUsize::new(0);

type GetIdFn = extern "C" fn(this: *mut Il2CppObject) -> i32;
type FindObjectsFn =
    extern "C" fn(type_: *mut Il2CppObject, include_inactive: bool) -> *mut Il2CppArray;
type SetTextFn = extern "C" fn(this: *mut Il2CppObject, value: *mut Il2CppString);
type GetIntFn = extern "C" fn(this: *mut Il2CppObject) -> i32;
type SetIntFn = extern "C" fn(this: *mut Il2CppObject, value: i32);
type SetBoolFn = extern "C" fn(this: *mut Il2CppObject, value: bool);

fn btrace(s: &str) {
    crate::android::main::btrace(s);
}

/// Shrink the description text so the longer detailed text fits the row, the
/// way the original `UpdateItemCommon` hook did (`set_best_fit_downscale`).
fn best_fit_downscale(desc_text: *mut Il2CppObject) {
    let gf = GET_FONTSIZE_ADDR.load(Ordering::Relaxed);
    let sb = SET_BEST_FIT_ADDR.load(Ordering::Relaxed);
    let smin = SET_BEST_FIT_MIN_ADDR.load(Ordering::Relaxed);
    let smax = SET_BEST_FIT_MAX_ADDR.load(Ordering::Relaxed);
    if gf == 0 || sb == 0 || smin == 0 || smax == 0 {
        return;
    }
    let get_font: GetIntFn = unsafe { std::mem::transmute(gf) };
    let set_min: SetIntFn = unsafe { std::mem::transmute(smin) };
    let set_max: SetIntFn = unsafe { std::mem::transmute(smax) };
    let set_bf: SetBoolFn = unsafe { std::mem::transmute(sb) };
    let cur = get_font(desc_text);
    set_min(desc_text, cur.min(10));
    set_max(desc_text, cur);
    set_bf(desc_text, true);
}

/// Runs on the Unity main thread (posted through the sync context). Must be a
/// non-capturing `fn()` so it can be scheduled as a delegate.
fn apply_on_main() {
    let h = Hachimi::instance();
    if !h.config.load().skill_data_desc {
        return;
    }

    // One-time master-DB load (plain il2cpp Connection/Query calls; the wrappers
    // fall back to the raw method address because the query `.text` hooks are not
    // installed in GUI-only mode).
    if !LOADED.load(Ordering::Relaxed) {
        h.init_skill_data_desc();
        LOADED.store(true, Ordering::Relaxed);
        btrace(&format!(
            "skill_desc: loaded {} descs from master.mdb",
            h.skill_data_desc.load().descs.len()
        ));
    }
    if h.skill_data_desc.load().descs.is_empty() {
        return;
    }

    let skill_cls = SKILL_CLASS.load(Ordering::Relaxed) as *mut Il2CppClass;
    let find_addr = FIND_OBJECTS_ADDR.load(Ordering::Relaxed);
    let set_text_addr = SET_TEXT_ADDR.load(Ordering::Relaxed);
    let get_id_addr = GET_ID_ADDR.load(Ordering::Relaxed);
    let info_field = INFO_FIELD.load(Ordering::Relaxed) as *mut FieldInfo;
    let desc_field = DESCTEXT_FIELD.load(Ordering::Relaxed) as *mut FieldInfo;
    if skill_cls.is_null()
        || find_addr == 0
        || set_text_addr == 0
        || get_id_addr == 0
        || info_field.is_null()
        || desc_field.is_null()
    {
        return;
    }

    let ty = il2cpp_class_get_type(skill_cls);
    if ty.is_null() {
        return;
    }
    let type_obj = il2cpp_type_get_object(ty);
    if type_obj.is_null() {
        return;
    }

    let find: FindObjectsFn = unsafe { std::mem::transmute(find_addr) };
    let arr = find(type_obj, true);
    if arr.is_null() {
        return;
    }

    let get_id: GetIdFn = unsafe { std::mem::transmute(get_id_addr) };
    let set_text: SetTextFn = unsafe { std::mem::transmute(set_text_addr) };

    let items = Array::<*mut Il2CppObject>::from(arr);
    for item in unsafe { items.as_slice() }.iter().copied() {
        if item.is_null() {
            continue;
        }
        let info = get_field_object_value::<Il2CppObject>(item, info_field);
        if info.is_null() {
            continue;
        }
        let skill_id = get_id(info);
        if let Some(desc) = TextDataQuery::get_skill_desc(skill_id) {
            if desc.is_null() {
                continue;
            }
            let desc_text = get_field_object_value::<Il2CppObject>(item, desc_field);
            if desc_text.is_null() {
                continue;
            }
            set_text(desc_text, desc);
            best_fit_downscale(desc_text);
        }
    }
}

pub fn install() {
    if !Hachimi::instance().config.load().skill_data_desc {
        return;
    }
    if STARTED.swap(1, Ordering::AcqRel) != 0 {
        return;
    }
    std::thread::Builder::new()
        .name("hachimi-skilldesc".to_owned())
        .spawn(run)
        .ok();
}

fn resolve() -> bool {
    let uma = match get_assembly_image(c"umamusume.dll") {
        Ok(i) => i,
        Err(_) => return false,
    };
    let ui = match get_assembly_image(c"UnityEngine.UI.dll") {
        Ok(i) => i,
        Err(_) => return false,
    };
    let libnative = match get_assembly_image(c"LibNative.Runtime.dll") {
        Ok(i) => i,
        Err(_) => return false,
    };

    let skill_cls = match get_class(uma, c"Gallop", c"PartsSingleModeSkillListItem") {
        Ok(c) => c,
        Err(_) => return false,
    };
    let info_cls = match find_nested_class(skill_cls, c"Info") {
        Ok(c) => c,
        Err(_) => return false,
    };
    let info_field = get_field_from_name(skill_cls, c"_info");
    let desc_field = get_field_from_name(skill_cls, c"_descText");
    let get_id = get_method_addr(info_cls, c"get_Id", 0);

    let text_cls = match get_class(ui, c"UnityEngine.UI", c"Text") {
        Ok(c) => c,
        Err(_) => return false,
    };
    let set_text = get_method_addr(text_cls, c"set_text", 1);
    let get_fontsize = get_method_addr(text_cls, c"get_fontSize", 0);
    let set_bf = get_method_addr(text_cls, c"set_resizeTextForBestFit", 1);
    let set_bf_min = get_method_addr(text_cls, c"set_resizeTextMinSize", 1);
    let set_bf_max = get_method_addr(text_cls, c"set_resizeTextMaxSize", 1);

    let find = unsafe {
        il2cpp_resolve_icall(
            c"UnityEngine.Object::FindObjectsOfType(System.Type,System.Boolean)".as_ptr(),
        )
    } as usize;

    // Resolve the Sqlite3 wrappers so `init_skill_data_desc` can read the master
    // DB without the (guard-tripping) query `.text` hooks.
    Connection::resolve(libnative);
    Query::resolve(libnative);

    if info_field.is_null() || desc_field.is_null() || get_id == 0 || set_text == 0 || find == 0 {
        btrace(&format!(
            "skill_desc: resolve incomplete info={} desc={} id={:#x} set_text={:#x} find={:#x}",
            info_field.is_null(),
            desc_field.is_null(),
            get_id,
            set_text,
            find
        ));
        return false;
    }

    SKILL_CLASS.store(skill_cls as usize, Ordering::Relaxed);
    INFO_FIELD.store(info_field as usize, Ordering::Relaxed);
    DESCTEXT_FIELD.store(desc_field as usize, Ordering::Relaxed);
    GET_ID_ADDR.store(get_id, Ordering::Relaxed);
    SET_TEXT_ADDR.store(set_text, Ordering::Relaxed);
    GET_FONTSIZE_ADDR.store(get_fontsize, Ordering::Relaxed);
    SET_BEST_FIT_ADDR.store(set_bf, Ordering::Relaxed);
    SET_BEST_FIT_MIN_ADDR.store(set_bf_min, Ordering::Relaxed);
    SET_BEST_FIT_MAX_ADDR.store(set_bf_max, Ordering::Relaxed);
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
    btrace(&format!("skill_desc: resolve ok={}", ok));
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
        if Hachimi::instance().config.load().skill_data_desc
            && !Thread::attached_threads().is_empty()
        {
            Thread::main_thread().schedule(apply_on_main);
        }
        std::thread::sleep(Duration::from_millis(800));
    }
}

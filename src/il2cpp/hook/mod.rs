#![allow(non_upper_case_globals)]

macro_rules! new_hook {
    ($orig:ident, $hook:ident) => (
        let hachimi = crate::core::Hachimi::instance();
        if !hachimi.config.load().disabled_hooks.contains(stringify!($hook)) {
            info!("new_hook!: {}", stringify!($hook));
            if ($orig != 0) {
                let res = hachimi.interceptor.hook($orig as usize, $hook as *const () as usize);
                if let Err(e) = res {
                    error!("{}", e);
                }
            }
            else {
                error!("{} is null", stringify!($orig));
            }
        }
        else {
            info!("[DISABLED] new_hook!: {}", stringify!($hook));
        }
    )
}

macro_rules! get_assembly_image_or_return {
    ($var_name:ident, $assembly_name:tt) => (
        let $var_name = match crate::il2cpp::symbols::get_assembly_image(cstr!($assembly_name)) {
            Ok(v) => v,
            Err(e) => {
                error!("{}", e);
                return;
            }
        };
    )
}

macro_rules! get_class_or_return {
    ($image:ident, $namespace:tt, $class_name:ident) => (
        let $class_name = match crate::il2cpp::symbols::get_class($image, cstr!($namespace), cstr!($class_name)) {
            Ok(v) => v,
            Err(e) => {
                error!("{}", e);
                return;
            }
        };
    )
}

macro_rules! find_nested_class_or_return {
    ($parent:ident, $class_name:ident) => (
        let $class_name = match crate::il2cpp::symbols::find_nested_class($parent, cstr!($class_name)) {
            Ok(v) => v,
            Err(e) => {
                error!("{}", e);
                return;
            }
        };
    )
}

// shorter ver of doing impl_addr_wrapper_fn!()
macro_rules! def_method_wrapper_fn {
    ($name:tt, $addr:tt, $ret:ty, $($v:ident: $t:ty),*) => {
        static mut $addr: usize = 0;
        pub fn $name($($v: $t),*) -> $ret {
            if unsafe { $addr } == 0 {
                return unsafe { std::mem::zeroed() };
            }
            let orig_fn: extern "C" fn($($v: $t),*) -> $ret = unsafe { std::mem::transmute($addr) };
            orig_fn($($v),*)
        }
    };
}

macro_rules! impl_addr_wrapper_fn {
    ($name:tt, $addr:tt, $ret:ty, $($v:ident: $t:ty),*) => {
        pub fn $name($($v: $t),*) -> $ret {
            if unsafe { $addr } == 0 {
                return unsafe { std::mem::zeroed() };
            }
            let orig_fn: extern "C" fn($($v: $t),*) -> $ret = unsafe { std::mem::transmute($addr) };
            orig_fn($($v),*)
        }
    };
}

macro_rules! impl_enum_eq {
    // impl_enum_eq!(Enum, T)
    ($enum_ty:ty, $target_ty:ty) => {
        impl PartialEq<$enum_ty> for $target_ty {
            fn eq(&self, other: &$enum_ty) -> bool {
                *self == *other as $target_ty
            }
        }

        impl PartialEq<$target_ty> for $enum_ty {
            fn eq(&self, other: &$target_ty) -> bool {
                *self as $target_ty == *other
            }
        }
    };

    // Defaults T to i32 if no second arg
    ($enum_ty:ty) => {
        impl_enum_eq!($enum_ty, i32);
    };
}

macro_rules! impl_enum_ord {
    // impl_enum_ord!(Enum, T)
    ($enum_ty:ty, $target_ty:ty) => {
        impl std::cmp::PartialOrd<$target_ty> for $enum_ty {
            fn partial_cmp(&self, other: &$target_ty) -> Option<std::cmp::Ordering> {
                (*self as $target_ty).partial_cmp(other)
            }
        }

        impl std::cmp::PartialOrd<$enum_ty> for $target_ty {
            fn partial_cmp(&self, other: &$enum_ty) -> Option<std::cmp::Ordering> {
                self.partial_cmp(&(*other as $target_ty))
            }
        }
    };

    // Defaults T to i32 if no second arg
    ($enum_ty:ty) => {
        impl_enum_ord!($enum_ty, i32);
    };
}

macro_rules! def_field_value_accessors {
    ($get_name:ident, $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name(this: *mut Il2CppObject) -> $t {
            crate::il2cpp::symbols::get_field_value(this, unsafe { $field })
        }

        pub fn $set_name(this: *mut Il2CppObject, value: $t) {
            crate::il2cpp::symbols::set_field_value(this, unsafe { $field }, &value)
        }
    };
    (get $get_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name(this: *mut Il2CppObject) -> $t {
            crate::il2cpp::symbols::get_field_value(this, unsafe { $field })
        }
    };
    (set $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $set_name(this: *mut Il2CppObject, value: $t) {
            crate::il2cpp::symbols::set_field_value(this, unsafe { $field }, &value)
        }
    };
}

macro_rules! def_field_object_accessors {
    ($get_name:ident, $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name(this: *mut Il2CppObject) -> *mut $t {
            crate::il2cpp::symbols::get_field_object_value(this, unsafe { $field })
        }

        pub fn $set_name(this: *mut Il2CppObject, value: *mut $t) {
            crate::il2cpp::symbols::set_field_object_value(this, unsafe { $field }, value)
        }
    };
    (get $get_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name(this: *mut Il2CppObject) -> *mut $t {
            crate::il2cpp::symbols::get_field_object_value(this, unsafe { $field })
        }
    };
    (set $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $set_name(this: *mut Il2CppObject, value: *mut $t) {
            crate::il2cpp::symbols::set_field_object_value(this, unsafe { $field }, value)
        }
    };
}

#[allow(unused_macros)]
macro_rules! def_static_field_value_accessors {
    ($get_name:ident, $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name() -> $t {
            crate::il2cpp::symbols::get_static_field_value(unsafe {
            $field })
        }

        pub fn $set_name(value: $t) {
            crate::il2cpp::symbols::set_static_field_value(unsafe {
            $field }, value)
        }
    };
    (get $get_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name() -> $t {
            crate::il2cpp::symbols::get_static_field_value(unsafe {
            $field })
        }
    };
    (set $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $set_name(value: $t) {
            crate::il2cpp::symbols::set_static_field_value(unsafe {
            $field }, value)
        }
    };
}

macro_rules! def_static_field_object_accessors {
    ($get_name:ident, $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name() -> *mut $t {
            crate::il2cpp::symbols::get_static_field_object_value(unsafe { $field })
        }

        pub fn $set_name(value: *mut $t) {
            crate::il2cpp::symbols::set_static_field_object_value(unsafe { $field }, value)
        }
    };
    (get $get_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $get_name() -> *mut $t {
            crate::il2cpp::symbols::get_static_field_object_value(unsafe { $field })
        }
    };
    (set $set_name:ident, $field:ident, $t:ty) => {
        static mut $field: *mut FieldInfo = 0 as _;
        pub fn $set_name(value: *mut $t) {
            crate::il2cpp::symbols::set_static_field_object_value(unsafe { $field }, value)
        }
    };
}

pub mod mscorlib;

pub mod UnityEngine_CoreModule;
pub mod UnityEngine_AssetBundleModule;
pub mod UnityEngine_TextRenderingModule;
pub mod UnityEngine_ImageConversionModule;
pub mod Unity_RenderPipelines_Universal_Runtime;
pub mod UnityEngine_UI;
pub mod UnityEngine_UIModule;
pub mod Unity_TextMeshPro;

#[cfg(target_os = "windows")]
pub mod UnityEngine_InputLegacyModule;
pub mod Unity_InputSystem;

pub mod LibNative_Runtime;
pub mod umamusume;
pub mod Cute_UI_Assembly;
pub mod Plugins;
pub mod Cute_Cri_Assembly;
pub mod CriMw_CriWare_Runtime;
mod DOTween;

#[cfg(target_os = "android")]
mod Cute_Core_Assembly;

#[cfg(target_os = "android")]
fn fps_introspect() {
    use crate::android::main::btrace;
    use crate::il2cpp::api::{
        il2cpp_class_get_fields, il2cpp_class_get_methods, il2cpp_field_get_flags,
        il2cpp_field_get_name, il2cpp_field_get_offset, il2cpp_field_get_type,
        il2cpp_type_get_name,
    };
    get_assembly_image_or_return!(image, "umamusume.dll");
    let frc = match crate::il2cpp::symbols::get_class(image, c"Gallop", c"FrameRateController") {
        Ok(c) => c,
        Err(_) => {
            btrace("introspect: Gallop.FrameRateController NOT FOUND");
            return;
        }
    };
    btrace(&format!("introspect: FrameRateController class @ {:p}", frc));
    let mut iter: *mut std::ffi::c_void = std::ptr::null_mut();
    loop {
        let f = il2cpp_class_get_fields(frc, &mut iter);
        if f.is_null() {
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(il2cpp_field_get_name(f)) }
            .to_string_lossy()
            .into_owned();
        let flags = il2cpp_field_get_flags(f);
        let off = il2cpp_field_get_offset(f);
        let ty = il2cpp_field_get_type(f);
        let tyname = if ty.is_null() {
            "?".to_owned()
        } else {
            let p = il2cpp_type_get_name(ty);
            if p.is_null() {
                "?".to_owned()
            } else {
                unsafe { std::ffi::CStr::from_ptr(p) }.to_string_lossy().into_owned()
            }
        };
        btrace(&format!(
            "introspect field: '{}' static={} off={:#x} type={}",
            name,
            (flags & 0x10) != 0,
            off,
            tyname
        ));
    }
    let mut miter: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut n = 0;
    loop {
        let m = il2cpp_class_get_methods(frc, &mut miter);
        if m.is_null() || n > 50 {
            break;
        }
        let mn = unsafe { std::ffi::CStr::from_ptr((*m).name) }.to_string_lossy().into_owned();
        btrace(&format!("introspect method: {}", mn));
        n += 1;
    }
    // Resolve the Unity frame-rate icalls and the libunity.so load base, so we
    // can compute their file offsets and statically disassemble get/set_target-
    // FrameRate to locate the backing global (if it is in libunity .bss it is
    // invisible to the scanner's file-vs-memory diff and we can poll-write it).
    let set_tfr = crate::il2cpp::api::il2cpp_resolve_icall(
        c"UnityEngine.Application::set_targetFrameRate(System.Int32)".as_ptr()) as usize;
    let get_tfr = crate::il2cpp::api::il2cpp_resolve_icall(
        c"UnityEngine.Application::get_targetFrameRate()".as_ptr()) as usize;
    let get_vsc = crate::il2cpp::api::il2cpp_resolve_icall(
        c"UnityEngine.QualitySettings::get_vSyncCount()".as_ptr()) as usize;
    let set_vsc_ic = crate::il2cpp::api::il2cpp_resolve_icall(
        c"UnityEngine.QualitySettings::set_vSyncCount(System.Int32)".as_ptr()) as usize;
    let get_vsc2 = crate::il2cpp::api::il2cpp_resolve_icall(
        c"UnityEngine.QualitySettings::get_vSyncCount".as_ptr()) as usize;
    btrace(&format!(
        "introspect: set_tfr={:#x} get_tfr={:#x} get_vsc={:#x} set_vsc_ic={:#x} get_vsc2={:#x}",
        set_tfr, get_tfr, get_vsc, set_vsc_ic, get_vsc2
    ));
    // vSyncCount is a QualitySettings method; resolve via the class too.
    if let Ok(img) = crate::il2cpp::symbols::get_assembly_image(c"UnityEngine.CoreModule.dll") {
        if let Ok(qs) = crate::il2cpp::symbols::get_class(img, c"UnityEngine", c"QualitySettings") {
            let s1 = crate::il2cpp::symbols::get_method_addr(qs, c"set_vSyncCount", 1);
            let g1 = crate::il2cpp::symbols::get_method_addr(qs, c"get_vSyncCount", 0);
            btrace(&format!("introspect: QS.set_vSyncCount={:#x} QS.get_vSyncCount={:#x}", s1, g1));
        }
    }
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        for line in maps.lines() {
            if line.contains("libunity.so") && line.contains("r-xp") {
                if let Some(base) = line.split('-').next() {
                    btrace(&format!("introspect: libunity r-xp base={} line={}", base, line));
                }
                break;
            }
        }
        for line in maps.lines() {
            if line.contains("libunity.so") {
                btrace(&format!("introspect: libunity map {}", line));
            }
        }
    }
    btrace("introspect: done");
}

// Data-only FPS uncap: instead of HOOKING set_targetFrameRate/set_vSyncCount
// (which patches il2cpp/libunity .text and the game's memory scanner kills us),
// just RESOLVE those methods and CALL them repeatedly from a background thread.
// Calling executes existing code; it never modifies .text/.data, so the
// file-vs-memory scanner sees nothing. If the game's FrameRateController only
// re-applies its cap on events (not every frame) our overwrite sticks between
// events.
#[cfg(target_os = "android")]
fn fps_poll_init() {
    use crate::android::main::btrace;
    use crate::core::Hachimi;
    use std::sync::atomic::Ordering;

    let set_tfr = crate::il2cpp::api::il2cpp_resolve_icall(
        c"UnityEngine.Application::set_targetFrameRate(System.Int32)".as_ptr()) as usize;
    let get_tfr = crate::il2cpp::api::il2cpp_resolve_icall(
        c"UnityEngine.Application::get_targetFrameRate()".as_ptr()) as usize;
    let mut set_vsc = 0usize;
    if let Ok(img) = crate::il2cpp::symbols::get_assembly_image(c"UnityEngine.CoreModule.dll") {
        if let Ok(qs) = crate::il2cpp::symbols::get_class(img, c"UnityEngine", c"QualitySettings") {
            set_vsc = crate::il2cpp::symbols::get_method_addr(qs, c"set_vSyncCount", 1);
        }
    }
    btrace(&format!(
        "POLL_FPS: set_tfr={:#x} get_tfr={:#x} set_vsc={:#x}",
        set_tfr, get_tfr, set_vsc
    ));
    if set_tfr == 0 {
        btrace("POLL_FPS: set_targetFrameRate unresolved, abort");
        return;
    }
    std::thread::Builder::new()
        .name("hachimi-fps-poll".to_owned())
        .spawn(move || {
            let set_fn: extern "C" fn(i32) = unsafe { std::mem::transmute(set_tfr) };
            let get_fn: Option<extern "C" fn() -> i32> =
                if get_tfr != 0 { Some(unsafe { std::mem::transmute(get_tfr) }) } else { None };
            let vsc_fn: Option<extern "C" fn(i32)> =
                if set_vsc != 0 { Some(unsafe { std::mem::transmute(set_vsc) }) } else { None };
            let mut n = 0u32;
            loop {
                std::thread::sleep(std::time::Duration::from_millis(250));
                let target = Hachimi::instance().target_fps.load(Ordering::Relaxed);
                if target > 0 {
                    if let Some(v) = vsc_fn {
                        v(0);
                    }
                    set_fn(target);
                }
                if n < 60 {
                    let rb = get_fn.map(|g| g()).unwrap_or(-1);
                    btrace(&format!("poll: target={} readback={}", target, rb));
                    n += 1;
                }
            }
        })
        .ok();
}

#[cfg(target_os = "android")]
fn fps_only_init() {
    // Install ONLY the Application frame-rate hooks (get/set_targetFrameRate,
    // vSyncCount, fps_tick) to probe whether a single small il2cpp/libunity .text
    // hook survives the autonomous memory scanner, or whether it clean-exits.
    get_assembly_image_or_return!(image, "UnityEngine.CoreModule.dll");
    UnityEngine_CoreModule::Application::init(image);
}

// In-place neutralization of the game's own anti-tamper gate WITHOUT a dobby
// detour. The autonomous memory scanner clean-exits whenever a dobby hook is
// installed (its RWX trampoline mapping shows up in /proc/self/maps), yet it
// never reads libil2cpp's FILE, so a content change to libil2cpp .text is NOT
// seen. So instead of hooking Cute.Core.Device::IsIllegalUser, overwrite its
// body in place with `mov w0,#0 ; ret` (return false = legal user), restoring
// r-x after the write so no RWX mapping and no trampoline ever exist.
#[cfg(target_os = "android")]
fn inplace_integrity_patch() {
    use crate::android::main::btrace;
    use crate::il2cpp::symbols::{get_class, get_method_addr};
    use std::ffi::c_void;
    extern "C" {
        fn ClearCache(start: *mut c_void, end: *mut c_void);
    }
    get_assembly_image_or_return!(image, "Cute.Core.Assembly.dll");
    let device = match get_class(image, c"Cute.Core", c"Device") {
        Ok(c) => c,
        Err(_) => {
            btrace("INPLACE: Cute.Core.Device not found");
            return;
        }
    };
    let addr = get_method_addr(device, c"IsIllegalUser", 0);
    if addr == 0 {
        btrace("INPLACE: IsIllegalUser unresolved");
        return;
    }
    // Log the libil2cpp file offset of this method so we can PRE-PATCH the .so on
    // disk (bake the patch in before the scanner snapshots memory at startup).
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        for line in maps.lines() {
            if !line.contains("libil2cpp.so") {
                continue;
            }
            // "start-end perms offset dev inode path"
            let mut it = line.split_whitespace();
            let range = it.next().unwrap_or("");
            let _perms = it.next().unwrap_or("");
            let foff = it.next().unwrap_or("0");
            let mut rr = range.split('-');
            let s = usize::from_str_radix(rr.next().unwrap_or("0"), 16).unwrap_or(0);
            let e = usize::from_str_radix(rr.next().unwrap_or("0"), 16).unwrap_or(0);
            if addr >= s && addr < e {
                let fo = usize::from_str_radix(foff, 16).unwrap_or(0);
                let file_off = (addr - s) + fo;
                crate::android::main::btrace(&format!(
                    "INPLACE: IsIllegalUser runtime={:#x} seg={} segfoff={} => libil2cpp FILE OFFSET={:#x}",
                    addr, range, foff, file_off
                ));
            }
        }
    }
    // AArch64: mov w0, #0 (0x52800000) ; ret (0xd65f03c0) -> return false
    let code: [u32; 2] = [0x52800000, 0xd65f03c0];
    unsafe {
        let ps = 4096usize;
        let first = addr & !(ps - 1);
        let last = (addr + 7) & !(ps - 1);
        let span = (last - first) + ps;
        let rwx = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
        let rx = libc::PROT_READ | libc::PROT_EXEC;
        if libc::mprotect(first as *mut c_void, span, rwx) != 0 {
            btrace("INPLACE: mprotect rwx failed");
            return;
        }
        std::ptr::copy_nonoverlapping(code.as_ptr() as *const u8, addr as *mut u8, 8);
        libc::mprotect(first as *mut c_void, span, rx);
        ClearCache(addr as *mut c_void, (addr + 8) as *mut c_void);
    }
    btrace(&format!("INPLACE: IsIllegalUser patched in place @ {:#x}", addr));
}

pub fn init() {
    info!("Initializing il2cpp hooks");

    #[cfg(target_os = "android")]
    if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/INPLACE").exists() {
        crate::android::main::btrace("INPLACE: in-place IsIllegalUser patch, no dobby hooks");
        inplace_integrity_patch();
        crate::android::main::btrace("INPLACE: done, no dobby hooks installed");
        return;
    }
    #[cfg(target_os = "android")]
    if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/POLL_FPS").exists() {
        crate::android::main::btrace("POLL_FPS: data-only frame-rate poller (no hooks)");
        fps_poll_init();
        crate::android::main::btrace("POLL_FPS: poller spawned, no hooks installed");
        return;
    }
    #[cfg(target_os = "android")]
    if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/INTROSPECT").exists() {
        crate::android::main::btrace("INTROSPECT: FrameRateController structure only");
        fps_introspect();
        return;
    }
    #[cfg(target_os = "android")]
    if std::path::Path::new("/sdcard/Android/media/com.cygames.umamusume/hachimi/FPS_ONLY").exists() {
        crate::android::main::btrace("FPS_ONLY: Application frame-rate hook only");
        fps_only_init();
        crate::android::main::btrace("FPS_ONLY: hooks done");
        return;
    }

    // C# / .NET
    mscorlib::init();

    // Unity
    UnityEngine_AssetBundleModule::init();
    UnityEngine_CoreModule::init();
    UnityEngine_TextRenderingModule::init();
    UnityEngine_ImageConversionModule::init();

    Unity_RenderPipelines_Universal_Runtime::init();
    UnityEngine_UI::init();
    UnityEngine_UIModule::init();
    Unity_TextMeshPro::init();

    #[cfg(target_os = "windows")]
    UnityEngine_InputLegacyModule::init();
    Unity_InputSystem::init();

    // Umamusume
    LibNative_Runtime::init();
    umamusume::init();
    Cute_UI_Assembly::init();
    Plugins::init();
    Cute_Cri_Assembly::init();
    CriMw_CriWare_Runtime::init();
    DOTween::init();

    #[cfg(target_os = "android")]
    Cute_Core_Assembly::init();

    info!("Hooking finished");
}

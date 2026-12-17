//! Debug probe: scan every il2cpp method name for frame-rate limiter
//! candidates. The Global build caps at 60 from inside the game loop
//! (targetFrameRate override has no effect), so find the limiter by name.
use std::ffi::CStr;

use crate::il2cpp::{api, types::*};

fn cstr(p: *const std::os::raw::c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

struct NameBuf(std::ffi::c_void, Vec<u8>);

unsafe extern "C" fn name_chunk(data: *mut std::os::raw::c_void, user_data: *mut std::os::raw::c_void) {
    let buf = &mut *(user_data as *mut Vec<u8>);
    if data.is_null() {
        return;
    }
    let mut len = 0usize;
    while unsafe { *(data as *const u8).add(len) } != 0 && len < 256 {
        len += 1;
    }
    buf.extend_from_slice(std::slice::from_raw_parts(data as *const u8, len));
}

fn type_name(t: *const Il2CppType) -> String {
    if t.is_null() {
        return "?".into();
    }
    let mut buf: Vec<u8> = Vec::new();
    unsafe {
        api::il2cpp_type_get_name_chunked(
            t,
            Some(name_chunk),
            &mut buf as *mut Vec<u8> as *mut std::os::raw::c_void,
        );
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn interesting(text: &str) -> bool {
    let t = text.to_lowercase();
    t.contains("fps")
        || t.contains("vsync")
        || t.contains("framerate")
        || t.contains("frame_rate")
        || t.contains("framesec")
        || t.contains("framelimit")
        || t.contains("maxframe")
        || t.contains("targetframe")
}

pub fn scan() {
    crate::android::main::btrace("limiter-scan: scan() body start");
    unsafe {
        let domain = api::il2cpp_domain_get();
        if domain.is_null() {
            crate::android::main::btrace("limiter-scan: no domain");
            return;
        }
        let mut count: usize = 0;
        let assemblies = api::il2cpp_domain_get_assemblies(domain, &mut count);
        if assemblies.is_null() || count == 0 {
            crate::android::main::btrace("limiter-scan: no assemblies");
            return;
        }
        crate::android::main::btrace(&format!("limiter-scan: {} assemblies", count));
        let mut hits = 0usize;
        for ai in 0..count {
            let assembly = *assemblies.add(ai);
            let image = api::il2cpp_assembly_get_image(assembly);
            if image.is_null() {
                continue;
            }
            let ncls = api::il2cpp_image_get_class_count(image);
            for ci in 0..ncls {
                let klass = api::il2cpp_image_get_class(image, ci) as *mut Il2CppClass;
                if klass.is_null() {
                    continue;
                }
                let ns = cstr(api::il2cpp_class_get_namespace(klass));
                let cn = cstr(api::il2cpp_class_get_name(klass));
                let class_hit = interesting(&cn);
                if cn == "FrameRateController" || cn.contains("FrameRateOverrideLayer") {
                    crate::android::main::btrace(&format!("limiter-scan: === class {}.{} ===", ns, cn));
                    let mut fi: *mut std::ffi::c_void = std::ptr::null_mut();
                    let mut f = api::il2cpp_class_get_fields(klass, &mut fi);
                    let mut fc = 0;
                    while !f.is_null() && fc < 60 {
                        let fnm = cstr(api::il2cpp_field_get_name(f));
                        let fty = type_name(unsafe { api::il2cpp_field_get_type(f) });
                        crate::android::main::btrace(&format!("limiter-scan:   field {} : {}", fnm, fty));
                        f = api::il2cpp_class_get_fields(klass, &mut fi);
                        fc += 1;
                    }
                    let mut mi: *mut std::ffi::c_void = std::ptr::null_mut();
                    let mut mm = api::il2cpp_class_get_methods(klass, &mut mi);
                    let mut mc = 0;
                    while !mm.is_null() && mc < 80 {
                        let mnm = cstr(api::il2cpp_method_get_name(mm));
                        let rty = type_name(unsafe { api::il2cpp_method_get_return_type(mm) });
                        crate::android::main::btrace(&format!(
                            "limiter-scan:   method {}({}) -> {}",
                            mnm,
                            api::il2cpp_method_get_param_count(mm),
                            rty
                        ));
                        mm = api::il2cpp_class_get_methods(klass, &mut mi);
                        mc += 1;
                    }
                }
                let mut iter: *mut std::ffi::c_void = std::ptr::null_mut();
                let mut m = api::il2cpp_class_get_methods(klass, &mut iter);
                while !m.is_null() {
                    let name = cstr(api::il2cpp_method_get_name(m));
                    if class_hit || interesting(&name) {
                        if hits < 400 {
                            crate::android::main::btrace(&format!(
                                "limiter-scan: {}.{}::{}({})",
                                ns,
                                cn,
                                name,
                                api::il2cpp_method_get_param_count(m)
                            ));
                            hits += 1;
                        }
                    }
                    m = api::il2cpp_class_get_methods(klass, &mut iter);
                }
            }
        }
        crate::android::main::btrace(&format!("limiter-scan: done, {} hits", hits));
    }
}
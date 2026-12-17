use crate::il2cpp::hook::UnityEngine_CoreModule::{GraphicsDeviceType_Vulkan, SystemInfo};

mod render_hook;
pub mod input_hook;
pub mod keymap;
pub mod vulkan_hook;

pub fn init() {
    crate::android::main::btrace("gui: init start");
    let renderer = crate::core::Hachimi::instance().config.load().android.gui_renderer.clone();
    let use_vulkan = if renderer == "vulkan" {
        crate::android::main::btrace("gui: forced vulkan");
        true
    }
    else if renderer == "egl" {
        crate::android::main::btrace("gui: forced egl");
        false
    }
    else {
        crate::android::main::btrace("gui: querying graphics device");
        let gfx_type = SystemInfo::get_graphicsDeviceType();
        crate::android::main::btrace(&format!("gui: gfx_type = {}", gfx_type));
        info!("Unity graphics device type: {}", gfx_type);
        gfx_type == GraphicsDeviceType_Vulkan
    };
    if use_vulkan {
        vulkan_hook::set_gui_ready();
    } else {
        vulkan_hook::disable();
        render_hook::init();
    }
    crate::android::main::btrace("gui: input hook");
    input_hook::init();
    crate::android::main::btrace("gui: init done");
}
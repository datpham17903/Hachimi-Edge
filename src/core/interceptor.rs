use std::{collections::hash_map, sync::Mutex};

use fnv::FnvHashMap;

use crate::interceptor_impl;

use super::Error;

#[derive(Default)]
pub struct Interceptor {
    hook_map: Mutex<FnvHashMap<usize, HookHandle>>
}

pub struct HookHandle {
    pub orig_addr: usize,
    pub trampoline_addr: usize,
    pub hook_type: HookType
}

impl HookHandle {
    unsafe fn unhook(&self) -> Result<(), Error> {
        match self.hook_type {
            HookType::Function => interceptor_impl::unhook(self),
            HookType::Vtable => interceptor_impl::unhook_vtable(self),
            HookType::Manual => Ok(())
        }
    }
}

pub enum HookType {
    Function,
    Vtable,
    /// A JNI data_-pointer replacement (no .text trampoline to restore);
    /// unhooking is a no-op since the process owns the ArtMethod for its life.
    Manual
}

impl Interceptor {
    pub fn hook(&self, orig_addr: usize, hook_addr: usize) -> Result<usize, Error> {
        match self.hook_map.lock().unwrap().entry(hook_addr) {
            hash_map::Entry::Occupied(e) => Ok(e.get().trampoline_addr),
            hash_map::Entry::Vacant(e) => {
                let trampoline_addr = unsafe { interceptor_impl::hook(orig_addr, hook_addr)? };
                e.insert(
                    HookHandle {
                        orig_addr,
                        trampoline_addr,
                        hook_type: HookType::Function
                    }
                );
                Ok(trampoline_addr)
            },
        }
    }

    pub fn hook_vtable(&self, vtable: *mut usize, vtable_index: usize, hook_addr: usize) -> Result<usize, Error> {
        match self.hook_map.lock().unwrap().entry(hook_addr) {
            hash_map::Entry::Occupied(e) => Ok(e.get().trampoline_addr),
            hash_map::Entry::Vacant(e) => {
                let hook_handle = unsafe { interceptor_impl::hook_vtable(vtable, vtable_index, hook_addr)? };
                let trampoline_addr = hook_handle.trampoline_addr;
                e.insert(hook_handle);
                Ok(trampoline_addr)
            }
        }
    }

    /// Register an already-installed hook whose "trampoline" is simply the
    /// original function pointer (used by the JNI ArtMethod.data_ replacement:
    /// no .text was patched, so there is nothing to build a trampoline from).
    /// Makes get_orig_fn!(hook) return `orig_addr`.
    pub fn register_manual(&self, hook_addr: usize, orig_addr: usize) {
        self.hook_map.lock().unwrap().insert(hook_addr, HookHandle {
            orig_addr,
            trampoline_addr: orig_addr,
            hook_type: HookType::Manual,
        });
    }

    pub fn get_trampoline_addr(&self, hook_addr: usize) -> usize {
        if let Some(hook) = self.hook_map.lock().unwrap().get(&hook_addr) {
            hook.trampoline_addr
        }
        else {
            warn!("Attempted to get invalid hook: {}", hook_addr);
            0
        }
    }

    /// Returns the trampoline (original) address when `hook_addr` is hooked, or
    /// `fallback` when it isn't. Unlike `get_trampoline_addr` this does not warn,
    /// so a hook wrapper may be called directly (with the raw method address as
    /// fallback) in GUI-only mode where the `.text` hook was never installed.
    pub fn trampoline_or(&self, hook_addr: usize, fallback: usize) -> usize {
        match self.hook_map.lock().unwrap().get(&hook_addr) {
            Some(hook) => hook.trampoline_addr,
            None => fallback
        }
    }

    pub fn unhook(&self, hook_addr: usize) -> Option<HookHandle> {
        let hook = self.hook_map.lock().unwrap().remove(&hook_addr)?;
        if let Err(e) = unsafe { hook.unhook() } {
            error!("Failed to unhook {}: {}", hook.orig_addr, e);
        }

        Some(hook)
    }

    pub fn unhook_all(&self) {
        for (_, hook) in self.hook_map.lock().unwrap().drain() {
            if let Err(e) = unsafe { hook.unhook() } {
                error!("Failed to unhook {}: {}", hook.orig_addr, e);
            }
        }
    }

    pub fn get_vtable_from_instance(instance_addr: usize) -> *mut usize {
        unsafe { interceptor_impl::get_vtable_from_instance(instance_addr) }
    }

    pub fn find_symbol_by_name(module: &str, symbol: &str) -> Result<usize, Error> {
        unsafe { interceptor_impl::find_symbol_by_name(module, symbol) }
    }
}

macro_rules! get_orig_fn {
    ($hook:ident, $type:tt) => (
        unsafe { std::mem::transmute::<usize, $type>(crate::core::Hachimi::instance().interceptor.get_trampoline_addr($hook as *const () as usize)) }
    )
}
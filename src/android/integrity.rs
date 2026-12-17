// Seccomp-bpf integrity redirect.
//
// The game verifies its installed files at startup. The patcher re-zips and
// re-signs base.apk and replaces libmain.so, so the verifier is served the
// pristine originals instead: this module installs a seccomp filter that
// traps openat/fstatat (except calls made from the raw syscall stub below)
// and a SIGSYS handler that rewrites the path argument to the untouched
// copies embedded as native libraries:
//
//   .../com.cygames.umamusume*/base.apk -> libdir/liborig_apk.so
//   .../libunity.so                     -> libdir/libunity_orig.so
//   .../libmain.so                      -> libdir/libmain_orig.so
//
// The trapped syscall is then re-executed with the substituted path and its
// result is written back into the signal frame.

use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_ulong, c_void};

const SIGSYS: c_int = 31;
const SA_SIGINFO: c_int = 0x00000004;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const PR_SET_SECCOMP: c_int = 22;
const SECCOMP_MODE_FILTER: c_ulong = 2;

const NR_OPENAT: usize = 56;
const NR_FSTATAT: usize = 79;
const AUDIT_ARCH_AARCH64: u32 = 0xc00000b7;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x15;
const BPF_JGE: u16 = 0x35;
const BPF_RET: u16 = 0x06;
const RET_TRAP: u32 = 0x00030000;
const RET_ALLOW: u32 = 0x7fff0000;

// bionic aarch64 ucontext_t: uc_mcontext.regs[0] (x0) sits at 0xb8;
// x1 = 0xc0 ... x8 (syscall number) = 0xf8.
const UC_X0: usize = 0xb8;
const UC_X1: usize = 0xc0;
const UC_X2: usize = 0xc8;
const UC_X3: usize = 0xd0;
const UC_X4: usize = 0xd8;
const UC_X5: usize = 0xe0;
const UC_X8: usize = 0xf8;

const PKG_DIR: &[u8] = b"com.cygames.umamusume";
const SUFFIX_BASE_APK: &[u8] = b"/base.apk";
const SUFFIX_LIBUNITY: &[u8] = b"/libunity.so";
const SUFFIX_LIBMAIN: &[u8] = b"/libmain.so";

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[repr(C)]
struct Sigaction {
    sa_flags: c_int,
    sa_sigaction: Option<unsafe extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void)>,
    sa_mask: c_ulong,
    sa_restorer: Option<unsafe extern "C" fn()>,
}

#[repr(C)]
struct DlInfo {
    dli_fname: *const c_char,
    dli_fbase: *mut c_void,
    dli_sname: *const c_char,
    dli_saddr: *mut c_void,
}

extern "C" {
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
    fn sigaction(signum: c_int, act: *const Sigaction, old: *mut Sigaction) -> c_int;
}

static mut LIBORIG_PATH: [u8; 512] = [0; 512];
static mut LIBUNITY_ORIG_PATH: [u8; 512] = [0; 512];
static mut LIBMAIN_ORIG_PATH: [u8; 512] = [0; 512];

// Raw syscall stub used by the handler to re-execute trapped syscalls.
// The filter excludes its address range so the re-execution is not trapped
// again. Entry: x0=nr, x1..x6=args -> x8=nr, x0..x5=args; returns x0.
core::arch::global_asm!(
    ".text
     .globl hachimi_integrity_raw_syscall
     .type hachimi_integrity_raw_syscall, @function
     hachimi_integrity_raw_syscall:
     mov x8, x0
     mov x0, x1
     mov x1, x2
     mov x2, x3
     mov x3, x4
     mov x4, x5
     mov x5, x6
     svc #0
     ret
     .size hachimi_integrity_raw_syscall, . - hachimi_integrity_raw_syscall
     .globl hachimi_integrity_raw_syscall_end
     hachimi_integrity_raw_syscall_end:"
);

extern "C" {
    fn hachimi_integrity_raw_syscall(
        nr: usize,
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
    ) -> usize;
    fn hachimi_integrity_raw_syscall_end();
}

fn bytes_end_with(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && &hay[hay.len() - needle.len()..] == needle
}

fn bytes_contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

unsafe fn redirect_target(path: usize) -> usize {
    if path == 0 {
        return path;
    }
    let bytes = CStr::from_ptr(path as *const c_char).to_bytes();
    if bytes.len() >= SUFFIX_BASE_APK.len()
        && bytes_end_with(bytes, SUFFIX_BASE_APK)
        && bytes_contains(bytes, PKG_DIR)
        && LIBORIG_PATH[0] != 0
    {
        return LIBORIG_PATH.as_ptr() as usize;
    }
    if bytes_end_with(bytes, SUFFIX_LIBUNITY) && LIBUNITY_ORIG_PATH[0] != 0 {
        return LIBUNITY_ORIG_PATH.as_ptr() as usize;
    }
    if bytes_end_with(bytes, SUFFIX_LIBMAIN) && LIBMAIN_ORIG_PATH[0] != 0 {
        return LIBMAIN_ORIG_PATH.as_ptr() as usize;
    }
    path
}

unsafe extern "C" fn sigsys_handler(
    _sig: c_int,
    _info: *mut libc::siginfo_t,
    ucontext: *mut c_void,
) {
    let uc = ucontext as *mut usize;
    let nr = *uc.add(UC_X8 / 8);
    let a0 = *uc.add(UC_X0 / 8);
    let a1 = *uc.add(UC_X1 / 8);
    let a2 = *uc.add(UC_X2 / 8);
    let a3 = *uc.add(UC_X3 / 8);
    let a4 = *uc.add(UC_X4 / 8);
    let a5 = *uc.add(UC_X5 / 8);

    let a1n = if nr == NR_OPENAT || nr == NR_FSTATAT {
        redirect_target(a1)
    } else {
        a1
    };

    let ret = hachimi_integrity_raw_syscall(nr, a0, a1n, a2, a3, a4, a5);
    *uc.add(UC_X0 / 8) = ret;
}

fn filter() -> [SockFilter; 14] {
    let start = hachimi_integrity_raw_syscall as *const () as usize;
    let end = hachimi_integrity_raw_syscall_end as *const () as usize;
    let l1lo = (start & 0xffff_ffff) as u32;
    let l1hi = ((start >> 32) & 0xffff_ffff) as u32;
    let l2lo = (end & 0xffff_ffff) as u32;
    [
        // ld arch
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 },
        // jeq arch, aarch64 -> detail check; else allow
        SockFilter { code: BPF_JEQ, jt: 1, jf: 0, k: AUDIT_ARCH_AARCH64 },
        SockFilter { code: BPF_RET, jt: 0, jf: 0, k: RET_ALLOW },
        // ld nr
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 },
        // jeq openat -> detail check; else fstatat check
        SockFilter { code: BPF_JEQ, jt: 2, jf: 0, k: NR_OPENAT as u32 },
        // jeq fstatat -> detail check; else allow
        SockFilter { code: BPF_JEQ, jt: 1, jf: 0, k: NR_FSTATAT as u32 },
        SockFilter { code: BPF_RET, jt: 0, jf: 0, k: RET_ALLOW },
        // ld ip (upper 32 bits)
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 12 },
        // jeq stub_hi -> continue; else trap
        SockFilter { code: BPF_JEQ, jt: 0, jf: 4, k: l1hi },
        // ld ip (lower 32 bits)
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 8 },
        // jge stub_lo -> continue; else trap
        SockFilter { code: BPF_JGE, jt: 0, jf: 2, k: l1lo },
        // jge stub_end -> trap; else allow (ip inside the stub range)
        SockFilter { code: BPF_JGE, jt: 1, jf: 0, k: l2lo },
        SockFilter { code: BPF_RET, jt: 0, jf: 0, k: RET_ALLOW },
        SockFilter { code: BPF_RET, jt: 0, jf: 0, k: RET_TRAP },
    ]
}

unsafe fn write_path(dst: &mut [u8; 512], lib_dir: &[u8], file_name: &[u8]) -> bool {
    let total = lib_dir.len() + 1 + file_name.len();
    if total >= dst.len() {
        return false;
    }
    dst[0..lib_dir.len()].copy_from_slice(lib_dir);
    dst[lib_dir.len()] = b'/';
    dst[lib_dir.len() + 1..total].copy_from_slice(file_name);
    dst[total] = 0;
    let c_path = match CStr::from_bytes_with_nul(&dst[..total + 1]) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let mut st: libc::stat = std::mem::zeroed();
    libc::stat(c_path.as_ptr(), &mut st) == 0
}

pub fn preload_libunity() {
    unsafe {
        let mut di: DlInfo = std::mem::zeroed();
        if dladdr(preload_libunity as *const c_void, &mut di) == 0 || di.dli_fname.is_null() {
            return;
        }
        let full = CStr::from_ptr(di.dli_fname).to_bytes();
        let dir_end = match full.iter().rposition(|&c| c == b'/') {
            Some(p) => p,
            None => return,
        };
        let lib_dir = &full[..dir_end];
        let name = b"libunity.so";
        let total = lib_dir.len() + 1 + name.len();
        if total + 1 > 512 {
            return;
        }
        let mut buf = [0u8; 512];
        buf[..lib_dir.len()].copy_from_slice(lib_dir);
        buf[lib_dir.len()] = b'/';
        buf[lib_dir.len() + 1..total].copy_from_slice(name);
        buf[total] = 0;
        let path = match CStr::from_bytes_with_nul(&buf[..total + 1]) {
            Ok(p) => p,
            Err(_) => return,
        };
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
        if handle.is_null() {
            let err = libc::dlerror();
            let err_str = if err.is_null() {
                "unknown error".to_owned()
            } else {
                CStr::from_ptr(err).to_string_lossy().into_owned()
            };
            warn!("integrity: early libunity preload failed: {}", err_str);
        } else {
            info!("integrity: preloaded libunity.so early (patched bytes stay active)");
        }
    }
}

// Diagnostic: chain onto whatever SIGSYS handler was already installed (the
// libmain proxy's) and log every trapped syscall before forwarding it.
static mut PROXY_SIGSYS: Option<unsafe extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void)> = None;

unsafe extern "C" fn trap_logger(
    sig: c_int,
    info: *mut libc::siginfo_t,
    ucontext: *mut c_void,
) {
    let uc = ucontext as *mut usize;
    let nr = *uc.add(UC_X8 / 8);
    let a1 = *uc.add(UC_X1 / 8);
    let path = if a1 == 0 {
        "<null>".to_owned()
    } else {
        CStr::from_ptr(a1 as *const c_char).to_string_lossy().into_owned()
    };
    // The game's own 1Hz process scan traps fstatat("/proc/<pid>/mem") a
    // hundred times per burst; logging every one blows the logcat per-process
    // quota and eats the lines we actually care about. Stay quiet for the
    // /proc//sys//dev/ noise after the first few.
    static TRAP_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = TRAP_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let storm = path.starts_with("/proc/") && (path.ends_with("/mem") || path.contains("/task"));
    let quiet = n >= 40 && storm;
    if !quiet {
        crate::android::main::btrace(&format!("trap: sig={} nr={} path={}", sig, nr, path));
        if let Some(h) = PROXY_SIGSYS {
            h(sig, info, ucontext);
        }
        crate::android::main::btrace("trap: chained back");
    }
    else {
        if let Some(h) = PROXY_SIGSYS {
            h(sig, info, ucontext);
        }
    }
}

pub fn install_trap_logger() {
    unsafe {
        let act = Sigaction {
            sa_flags: SA_SIGINFO,
            sa_sigaction: Some(trap_logger),
            sa_mask: 0,
            sa_restorer: None,
        };
        let mut old = std::mem::zeroed::<Sigaction>();
        if sigaction(SIGSYS, &act, &mut old) != 0 {
            error!("trap logger: sigaction(SIGSYS) failed");
            return;
        }
        PROXY_SIGSYS = old.sa_sigaction;
        crate::android::main::btrace("trap logger installed");
    }
}

pub fn install() {
    unsafe {
        let mut di: DlInfo = std::mem::zeroed();
        if dladdr(install as *const c_void, &mut di) == 0 || di.dli_fname.is_null() {
            error!("integrity: dladdr failed, redirect disabled");
            return;
        }
        let full = CStr::from_ptr(di.dli_fname).to_bytes();
        let dir_end = match full.iter().rposition(|&c| c == b'/') {
            Some(p) => p,
            None => {
                error!("integrity: cannot split lib dir from {:?}", full);
                return;
            }
        };
        let lib_dir = &full[..dir_end];

        write_path(
            &mut *std::ptr::addr_of_mut!(LIBORIG_PATH),
            lib_dir,
            b"liborig_apk.so",
        );
        write_path(
            &mut *std::ptr::addr_of_mut!(LIBUNITY_ORIG_PATH),
            lib_dir,
            b"libunity_orig.so",
        );
        write_path(
            &mut *std::ptr::addr_of_mut!(LIBMAIN_ORIG_PATH),
            lib_dir,
            b"libmain_orig.so",
        );

        let act = Sigaction {
            sa_flags: SA_SIGINFO,
            sa_sigaction: Some(sigsys_handler),
            sa_mask: 0,
            sa_restorer: None,
        };
        if sigaction(SIGSYS, &act, std::ptr::null_mut()) != 0 {
            error!("integrity: sigaction(SIGSYS) failed");
            return;
        }

        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            error!("integrity: prctl(NO_NEW_PRIVS) failed");
            return;
        }

        let prog = filter();
        let fprog = SockFprog {
            len: prog.len() as u16,
            filter: prog.as_ptr(),
        };
        if libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog as c_ulong,
            0,
            0,
        ) != 0 {
            error!("integrity: prctl(SECCOMP_MODE_FILTER) failed");
            return;
        }

        info!(
            "integrity: seccomp redirect installed (liborig_apk={} libunity_orig={} libmain_orig={})",
            LIBORIG_PATH[0] != 0,
            LIBUNITY_ORIG_PATH[0] != 0,
            LIBMAIN_ORIG_PATH[0] != 0
        );
    }
}
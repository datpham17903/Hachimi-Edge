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
use std::sync::atomic::{AtomicBool, Ordering};

// The maps redirect stays OFF during early boot (so the app's own linker/ART/
// dobby and Hachimi's JavaVM ELF scan all read the real /proc/self/maps) and is
// armed only after boot settles, in time for the guard's late check-B maps scan.
static MAPS_SPOOF_ARMED: AtomicBool = AtomicBool::new(false);

const SIGSYS: c_int = 31;
const SA_SIGINFO: c_int = 0x00000004;
// Re-enter the handler on a nested SIGSYS instead of letting the kernel kill the
// process: trapping readlinkat (high frequency) means a second trapped syscall
// can fire while SIGSYS is masked inside the handler. The handler only touches
// the stack, a static table and the IP-excluded stub, so re-entry is safe.
const SA_NODEFER: c_int = 0x40000000;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const PR_SET_SECCOMP: c_int = 22;
const SECCOMP_MODE_FILTER: c_ulong = 2;
// seccomp(2) syscall + TSYNC: apply the filter to EVERY thread in the process,
// so a deferred install from a background poller still covers the main thread
// and whatever thread the guard runs on.
const NR_SECCOMP: usize = 277;
const SECCOMP_SET_MODE_FILTER: usize = 1;
const SECCOMP_FILTER_FLAG_TSYNC: usize = 1;

const NR_OPENAT: usize = 56;
const NR_FSTATAT: usize = 79;
const NR_READ: usize = 63;
const NR_CLOSE: usize = 57;
const NR_READLINKAT: usize = 78;
const AT_FDCWD: usize = -100i64 as usize;
const AUDIT_ARCH_AARCH64: u32 = 0xc00000b7;

// Where the background thread writes the scrubbed /proc/self/maps.
const MAPS_FILTERED: &str = "/data/user/0/com.cygames.umamusume/files/.hmaps";
const MAPS_FILTERED_C: &[u8] = b"/data/user/0/com.cygames.umamusume/files/.hmaps\0";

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
const SUFFIX_SPLIT_APK: &[u8] = b"/split_config.arm64_v8a.apk";
const SUFFIX_LIBUNITY: &[u8] = b"/libunity.so";
const SUFFIX_LIBMAIN: &[u8] = b"/libmain.so";
const SUFFIX_LIB4E06: &[u8] = b"/lib__4e06__.so";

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
static mut LIBORIG_SPLIT_PATH: [u8; 512] = [0; 512];
static mut LIBUNITY_ORIG_PATH: [u8; 512] = [0; 512];
static mut LIBMAIN_ORIG_PATH: [u8; 512] = [0; 512];
static mut LIB4E06_ORIG_PATH: [u8; 512] = [0; 512];

// DIAGNOSTIC: log trapped paths to logcat with no heap/format (signal-safe).
// __android_log_write only writev()s to the already-connected logd fd (nr 66,
// untrapped); no alloc, unlike btrace's format!.
extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

unsafe fn diag_log(nr: usize, redir: bool, path_ptr: usize) {
    if path_ptr == 0 {
        return;
    }
    let mut buf = [0u8; 600];
    let mut n = 0usize;
    let mut tmp = [0u8; 8];
    let mut t = 0;
    let mut v = nr;
    if v == 0 { tmp[t] = b'0'; t += 1; }
    while v > 0 { tmp[t] = b'0' + (v % 10) as u8; t += 1; v /= 10; }
    while t > 0 { t -= 1; buf[n] = tmp[t]; n += 1; }
    buf[n] = b' '; n += 1;
    buf[n] = b'r'; n += 1;
    buf[n] = if redir { b'1' } else { b'0' }; n += 1;
    buf[n] = b' '; n += 1;
    let p = path_ptr as *const u8;
    let mut i = 0usize;
    while i < 540 {
        let c = *p.add(i);
        if c == 0 { break; }
        buf[n] = c; n += 1; i += 1;
    }
    buf[n] = 0; // NUL terminate for __android_log_write
    __android_log_write(4 /* INFO */, c"GUARDIO2".as_ptr(), buf.as_ptr() as *const c_char);
}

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

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

// --- fd -> original-path table, so readlink(/proc/self/fd/N) can be spoofed ---
//
// When the guard opens base.apk/split and our redirect serves it a *_orig.so
// instead, the kernel fd now points at the orig lib. A guard that cross-checks
// readlink("/proc/self/fd/N") would see the wrong path and detect the redirect.
// We record (fd -> the path the guard asked for) on every redirected openat and
// hand that original path back from readlinkat, so the fd looks untouched.
const FD_TABLE_LEN: usize = 64;

#[derive(Clone, Copy)]
struct FdEntry {
    fd: i32,
    len: u16,
    path: [u8; 256],
}

static mut FD_TABLE: [FdEntry; FD_TABLE_LEN] = [FdEntry { fd: -1, len: 0, path: [0; 256] }; FD_TABLE_LEN];

// Signal-safe: no alloc. Records the ORIGINAL path the guard requested, keyed by
// the fd the (redirected) openat returned.
unsafe fn record_fd(fd: i32, orig_path_ptr: usize) {
    if fd < 0 || orig_path_ptr == 0 {
        return;
    }
    let bytes = CStr::from_ptr(orig_path_ptr as *const c_char).to_bytes();
    let slot = (fd as usize) % FD_TABLE_LEN;
    let e = &mut (*std::ptr::addr_of_mut!(FD_TABLE))[slot];
    e.fd = fd;
    let n = bytes.len().min(e.path.len());
    e.path[..n].copy_from_slice(&bytes[..n]);
    e.len = n as u16;
}

// If `path_ptr` is "/proc/<self|pid>/fd/N" and N is a redirected fd we recorded,
// return (ptr,len) of the original path to report; else None (real readlink).
unsafe fn readlink_spoof(path_ptr: usize) -> Option<(*const u8, usize)> {
    if path_ptr == 0 {
        return None;
    }
    let bytes = CStr::from_ptr(path_ptr as *const c_char).to_bytes();
    if !bytes_contains(bytes, b"/proc/") {
        return None;
    }
    let pos = find_subslice(bytes, b"/fd/")?;
    let num = &bytes[pos + 4..];
    let mut fd: i32 = 0;
    let mut any = false;
    for &c in num {
        if c.is_ascii_digit() {
            fd = fd.wrapping_mul(10).wrapping_add((c - b'0') as i32);
            any = true;
        } else {
            return None; // trailing junk after the number: not a bare fd link
        }
    }
    if !any {
        return None;
    }
    let slot = (fd as usize) % FD_TABLE_LEN;
    let e = &(*std::ptr::addr_of!(FD_TABLE))[slot];
    if e.fd == fd && e.len > 0 {
        Some((e.path.as_ptr(), e.len as usize))
    } else {
        None
    }
}

// Read a file with the IP-excluded raw-syscall stub so the read bypasses our own
// openat redirect (used to read the REAL /proc/self/maps without recursing).
unsafe fn raw_read_file(path_cstr: *const c_char) -> Option<Vec<u8>> {
    let fd = hachimi_integrity_raw_syscall(NR_OPENAT, AT_FDCWD, path_cstr as usize, 0, 0, 0, 0)
        as isize;
    if fd < 0 {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(96 * 1024);
    let mut buf = [0u8; 8192];
    loop {
        let n = hachimi_integrity_raw_syscall(
            NR_READ,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
            0,
        ) as isize;
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    hachimi_integrity_raw_syscall(NR_CLOSE, fd as usize, 0, 0, 0, 0, 0);
    Some(out)
}

// Drop every /proc/self/maps line that mentions our injected payload so a guard
// scanning maps cannot see libhachimi (or the proxy's own secondary name).
fn filter_maps(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut start = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        if data[i] == b'\n' {
            let line = &data[start..=i];
            if !maps_line_hidden(line) {
                out.extend_from_slice(line);
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < data.len() {
        let line = &data[start..];
        if !maps_line_hidden(line) {
            out.extend_from_slice(line);
        }
    }
    out
}

fn maps_line_hidden(line: &[u8]) -> bool {
    // Hide our injected payload and every seccomp-redirect backing file: a guard
    // reading /proc/self/maps must not see that its base.apk / libunity.so /
    // lib__4e06__.so reads were served from liborig_apk.so / libunity_orig.so /
    // lib__4e06___orig.so (or libmain_orig.so), nor that libhachimi is mapped.
    bytes_contains(line, b"libhachimi")
        || bytes_contains(line, b"_orig.so")
        || bytes_contains(line, b".hmaps")
}

fn refresh_filtered_maps() {
    unsafe {
        if let Some(data) = raw_read_file(c"/proc/self/maps".as_ptr()) {
            let filtered = filter_maps(&data);
            let tmp = "/data/user/0/com.cygames.umamusume/files/.hmaps.tmp";
            if std::fs::write(tmp, &filtered).is_ok() {
                let _ = std::fs::rename(tmp, MAPS_FILTERED);
            }
        }
    }
}

// Background thread (no seccomp filter of its own) that keeps the scrubbed maps
// file fresh; the main-thread openat redirect points guard reads of
// /proc/self/maps at it.
pub fn start_maps_spoof() {
    let _ = std::fs::create_dir_all("/data/user/0/com.cygames.umamusume/files");
    refresh_filtered_maps();
    std::thread::Builder::new()
        .name("hm-maps".to_owned())
        .spawn(|| {
            // Maps redirect left DISARMED: redirecting /proc/self/maps to the
            // scrubbed copy made the guard SIGSYS on its first maps read (~1s). The
            // guard's self-kill is neutered at the exit_group syscall instead.
            loop {
                refresh_filtered_maps();
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        })
        .ok();
}

unsafe fn redirect_target(nr: usize, path: usize) -> usize {
    if path == 0 {
        return path;
    }
    let bytes = CStr::from_ptr(path as *const c_char).to_bytes();
    // A guard that opens /proc/self/maps (or /proc/<pid>/maps) to scan loaded
    // libraries gets the scrubbed copy instead, which omits libhachimi. Only
    // openat is rewritten so a newfstatat still reports the real procfs size (0).
    if nr == NR_OPENAT
        && MAPS_SPOOF_ARMED.load(Ordering::Relaxed)
        && bytes_end_with(bytes, b"/maps")
        && bytes_contains(bytes, b"/proc/")
        && MAPS_FILTERED_C[0] != 0
    {
        return MAPS_FILTERED_C.as_ptr() as usize;
    }
    if bytes.len() >= SUFFIX_BASE_APK.len()
        && bytes_end_with(bytes, SUFFIX_BASE_APK)
        && bytes_contains(bytes, PKG_DIR)
        && LIBORIG_PATH[0] != 0
    {
        return LIBORIG_PATH.as_ptr() as usize;
    }
    if bytes_end_with(bytes, SUFFIX_SPLIT_APK)
        && bytes_contains(bytes, PKG_DIR)
        && LIBORIG_SPLIT_PATH[0] != 0
    {
        return LIBORIG_SPLIT_PATH.as_ptr() as usize;
    }
    if bytes_end_with(bytes, SUFFIX_LIBUNITY) && LIBUNITY_ORIG_PATH[0] != 0 {
        return LIBUNITY_ORIG_PATH.as_ptr() as usize;
    }
    // lib__4e06__.so on disk is libhachimi (26 MB); the guard's per-library
    // integrity scan expects the genuine guard lib (1.6 MB). Serve the genuine
    // one for the guard's file reads so its hash/size check passes, while the
    // loaded __4e06__ in memory stays libhachimi.
    if bytes_end_with(bytes, SUFFIX_LIB4E06) && LIB4E06_ORIG_PATH[0] != 0 {
        return LIB4E06_ORIG_PATH.as_ptr() as usize;
    }
    // NOTE: libmain.so is deliberately NOT redirected in the proxy build. The
    // loaded libmain.so is the tiny proxy (~7KB); redirecting its file read to
    // libmain_orig made the on-disk bytes (pristine Unity, 6728) disagree with
    // the in-memory mapping (the proxy, 7032), and the guard's file-vs-memory
    // consistency check (check B) then self-exited. Serving the proxy's own file
    // keeps disk == memory. (The 26KB-direct build's reason for redirecting
    // libmain does not apply here.)
    let _ = SUFFIX_LIBMAIN;
    let _ = &MAPS_FILTERED;
    path
}

// Signal-safe: "GUARDSEQ <seq> <nr>" with no heap/format.
unsafe fn diag_nr(seq: u32, nr: usize) {
    let mut buf = [0u8; 32];
    let mut n = 0usize;
    let mut tmp = [0u8; 10];
    for &val in &[seq as usize, nr] {
        let mut t = 0;
        let mut v = val;
        if v == 0 { tmp[t] = b'0'; t += 1; }
        while v > 0 { tmp[t] = b'0' + (v % 10) as u8; t += 1; v /= 10; }
        while t > 0 { t -= 1; buf[n] = tmp[t]; n += 1; }
        buf[n] = b' '; n += 1;
    }
    buf[n] = 0;
    __android_log_write(4, c"GUARDSEQ".as_ptr(), buf.as_ptr() as *const c_char);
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

    // readlinkat("/proc/<self|pid>/fd/N"): if N is a fd whose open we redirected,
    // report the ORIGINAL path the guard asked for, so the redirect stays hidden.
    if nr == NR_READLINKAT {
        if let Some((p, len)) = readlink_spoof(a1) {
            let bufsiz = a3;
            let n = len.min(bufsiz);
            if a2 != 0 && n > 0 {
                core::ptr::copy_nonoverlapping(p, a2 as *mut u8, n);
            }
            // No diag_log here: readlinkat is high-frequency; logging every spoof
            // adds latency (and a potential nested trap) on the guard's hot path.
            *uc.add(UC_X0 / 8) = n; // readlink returns bytes written (no NUL)
            return;
        }
    }

    let a1n = if nr == NR_OPENAT || nr == NR_FSTATAT {
        let r = redirect_target(nr, a1);
        // DIAG: log EVERY trapped openat/fstatat (r1=redirected, r0=passthrough) so
        // the last line before a fatal SIGSYS shows what the main thread was doing,
        // and whether the handler keeps running right up to death (vs the guard
        // bypassing it with its own RET_KILL filter / replaced handler).
        diag_log(nr, r != a1, a1);
        r
    } else {
        a1
    };

    let ret = hachimi_integrity_raw_syscall(nr, a0, a1n, a2, a3, a4, a5);
    // Remember the fd of a redirected open so its /proc/self/fd/N link can be
    // spoofed back to the path the guard believes it opened.
    if nr == NR_OPENAT && a1n != a1 && (ret as isize) >= 0 {
        record_fd(ret as i32, a1);
    }
    *uc.add(UC_X0 / 8) = ret;
}

fn filter() -> [SockFilter; 14] {
    let start = hachimi_integrity_raw_syscall as *const () as usize;
    let end = hachimi_integrity_raw_syscall_end as *const () as usize;
    let l1lo = (start & 0xffff_ffff) as u32;
    let l1hi = ((start >> 32) & 0xffff_ffff) as u32;
    let l2lo = (end & 0xffff_ffff) as u32;
    // Only openat/fstatat are trapped (IP-gated to exclude the re-exec stub).
    // readlinkat is deliberately NOT trapped (early SIGSYS loop), and blocking
    // exit_group was reverted (it only flipped the guard's kill to SIGSYS; in
    // approach A the guard passes its scan so there is no kill to block).
    [
        // [0] ld arch
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 },
        // [1] jeq arch, aarch64 -> nr check; else allow
        SockFilter { code: BPF_JEQ, jt: 1, jf: 0, k: AUDIT_ARCH_AARCH64 },
        // [2]
        SockFilter { code: BPF_RET, jt: 0, jf: 0, k: RET_ALLOW },
        // [3] ld nr
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 },
        // [4] jeq openat -> ip check [7]
        SockFilter { code: BPF_JEQ, jt: 2, jf: 0, k: NR_OPENAT as u32 },
        // [5] jeq fstatat -> ip check [7]
        SockFilter { code: BPF_JEQ, jt: 1, jf: 0, k: NR_FSTATAT as u32 },
        // [6] not a watched syscall -> allow
        SockFilter { code: BPF_RET, jt: 0, jf: 0, k: RET_ALLOW },
        // [7] ld ip (upper 32 bits)
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 12 },
        // [8] jeq stub_hi -> continue; else trap [13]
        SockFilter { code: BPF_JEQ, jt: 0, jf: 4, k: l1hi },
        // [9] ld ip (lower 32 bits)
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 8 },
        // [10] jge stub_lo -> continue; else trap [13]
        SockFilter { code: BPF_JGE, jt: 0, jf: 2, k: l1lo },
        // [11] jge stub_end -> trap [13]; else allow (ip inside the stub range)
        SockFilter { code: BPF_JGE, jt: 1, jf: 0, k: l2lo },
        // [12]
        SockFilter { code: BPF_RET, jt: 0, jf: 0, k: RET_ALLOW },
        // [13]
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
        Err(_) => {
            dst[0] = 0;
            return false;
        }
    };
    let mut st: libc::stat = std::mem::zeroed();
    if libc::stat(c_path.as_ptr(), &mut st) == 0 {
        true
    } else {
        // Target file not shipped: disable this redirect rule (callers test
        // dst[0] != 0) so we never redirect a guard read to a missing file.
        dst[0] = 0;
        false
    }
}

/// True when this library is loaded at a path ending in "/libmain.so" (the
/// game's own loader slot, which chains to libmain_orig.so). False means we were
/// loaded as a separate library (e.g. libhachimi.so) and must not chain. If the
/// path can't be resolved, assume libmain to preserve the original behavior.
pub fn loaded_as_libmain() -> bool {
    unsafe {
        let mut di: DlInfo = std::mem::zeroed();
        if dladdr(loaded_as_libmain as *const c_void, &mut di) == 0 || di.dli_fname.is_null() {
            return true;
        }
        let full = CStr::from_ptr(di.dli_fname).to_bytes();
        bytes_end_with(full, b"/libmain.so")
    }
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

// Resolve the redirect target paths, start the maps thread, arm the SIGSYS
// handler and set NO_NEW_PRIVS -- everything EXCEPT loading the seccomp filter.
// Safe to call very early: without the filter nothing traps, so it cannot
// interfere with the app's early boot I/O.
fn install_prep() -> bool {
    unsafe {
        let mut di: DlInfo = std::mem::zeroed();
        if dladdr(install_prep as *const c_void, &mut di) == 0 || di.dli_fname.is_null() {
            error!("integrity: dladdr failed, redirect disabled");
            return false;
        }
        let full = CStr::from_ptr(di.dli_fname).to_bytes();
        let dir_end = match full.iter().rposition(|&c| c == b'/') {
            Some(p) => p,
            None => {
                error!("integrity: cannot split lib dir from {:?}", full);
                return false;
            }
        };
        let lib_dir = &full[..dir_end];

        write_path(&mut *std::ptr::addr_of_mut!(LIBORIG_PATH), lib_dir, b"liborig_apk.so");
        write_path(&mut *std::ptr::addr_of_mut!(LIBORIG_SPLIT_PATH), lib_dir, b"liborig_split.so");
        write_path(&mut *std::ptr::addr_of_mut!(LIBUNITY_ORIG_PATH), lib_dir, b"libunity_orig.so");
        write_path(&mut *std::ptr::addr_of_mut!(LIBMAIN_ORIG_PATH), lib_dir, b"libmain_orig.so");
        write_path(&mut *std::ptr::addr_of_mut!(LIB4E06_ORIG_PATH), lib_dir, b"lib__4e06___orig.so");

        // start_maps_spoof();  // DISABLED: early maps trapping -> SIGSYS (sig31)
        // crash-loop at boot. The working reference apk uses a minimal base.apk
        // redirect with NO /proc/self/maps spoofing, so drop it.

        // Pre-connect the logd socket so in-handler logging only writev()s.
        __android_log_write(4, c"GUARDIO2".as_ptr(), c"diag: logd preconnect".as_ptr());

        let act = Sigaction {
            sa_flags: SA_SIGINFO | SA_NODEFER,
            sa_sigaction: Some(sigsys_handler),
            sa_mask: 0,
            sa_restorer: None,
        };
        if sigaction(SIGSYS, &act, std::ptr::null_mut()) != 0 {
            error!("integrity: sigaction(SIGSYS) failed");
            return false;
        }
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            error!("integrity: prctl(NO_NEW_PRIVS) failed");
            return false;
        }
        true
    }
}

// Load the seccomp filter on the CURRENT thread only (prctl).
fn install_filter_prctl() -> bool {
    // Arm the seccomp filter at most once per process. Several entry points can
    // reach here (proxy's uma_install_redirect, the DT_NEEDED ctor, JNI_OnLoad);
    // stacking identical filters is wasteful and muddies debugging.
    static FILTER_INSTALLED: AtomicBool = AtomicBool::new(false);
    if FILTER_INSTALLED.swap(true, Ordering::SeqCst) {
        return true;
    }
    unsafe {
        let prog = filter();
        let fprog = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
        if libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog as c_ulong,
            0,
            0,
        ) != 0 {
            error!("integrity: prctl(SECCOMP_MODE_FILTER) failed");
            return false;
        }
        true
    }
}

// Load the seccomp filter on EVERY thread in the process (seccomp + TSYNC), so a
// deferred install from a background thread still covers the main thread and the
// guard's threads.
fn install_filter_tsync() -> bool {
    unsafe {
        let prog = filter();
        let fprog = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
        let r = libc::syscall(
            NR_SECCOMP as libc::c_long,
            SECCOMP_SET_MODE_FILTER as libc::c_long,
            SECCOMP_FILTER_FLAG_TSYNC as libc::c_long,
            &fprog as *const SockFprog,
        );
        if r != 0 {
            error!("integrity: seccomp(TSYNC) failed: {}", r);
            return false;
        }
        true
    }
}

pub fn install() {
    if !install_prep() {
        return;
    }
    if install_filter_prctl() {
        info!("integrity: seccomp redirect installed (prctl, this thread)");
    }
}

// android_dlopen_ext hook: the guard's signature check runs in libil2cpp.so's
// constructor, i.e. BEFORE dlopen("libil2cpp.so") returns, so a background poll
// is always too late. Instead we hook the loader itself and arm the seccomp
// filter on the loading (main) thread the instant libil2cpp is about to map,
// then chain to the real loader. Early boot (before il2cpp) stays un-trapped.
type DlopenExtFn = unsafe extern "C" fn(*const c_char, c_int, *const c_void) -> *mut c_void;
type DlopenFn = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
static mut ORIG_DLOPEN_EXT: Option<DlopenExtFn> = None;
static mut ORIG_DLOPEN: Option<DlopenFn> = None;
static FILTER_ARMED: AtomicBool = AtomicBool::new(false);

// Arm the seccomp filter (once) right before libil2cpp.so is mapped. We install
// on THIS thread only (prctl, not TSYNC): the il2cpp constructor -- where the
// guard's signature check runs -- executes on the very thread that dlopen()s it,
// i.e. this one, so a this-thread filter covers check A while leaving every other
// thread un-trapped. TSYNC covered all threads and the resulting openat/fstatat
// storm during the 190 MB il2cpp map killed the process with SIGSYS.
unsafe fn maybe_arm_filter(filename: *const c_char) {
    if filename.is_null() || FILTER_ARMED.load(Ordering::SeqCst) {
        return;
    }
    let name = CStr::from_ptr(filename).to_bytes();
    if bytes_contains(name, b"libil2cpp") {
        FILTER_ARMED.store(true, Ordering::SeqCst);
        let tid = libc::syscall(libc::SYS_gettid) as i32;
        let msg = format!("arming on tid={} for {:?}\0", tid, CStr::from_ptr(filename));
        __android_log_write(4, c"GUARDIO2".as_ptr(), msg.as_ptr() as *const c_char);
        let ok = install_filter_prctl();
        __android_log_write(
            4,
            c"GUARDIO2".as_ptr(),
            if ok { c"filter armed (prctl, this thread)".as_ptr() }
            else { c"filter arm FAILED".as_ptr() },
        );
    }
}

// Inline libc hooks for the genuine guard's EARLY check A. The guard loads in
// attachBaseContext and reads base.apk (and, because we add a DT_NEEDED to it,
// lib__4e06__.so) via libc's openat/__openat_2 to verify the app signature --
// this happens before libil2cpp loads, so the deferred seccomp arming is too
// late, and arming seccomp this early is fatal (ART threads inherit a filter
// some of them block SIGSYS on). A plain inline function hook on libc openat
// redirects those reads to the pristine files with no seccomp involved. The
// later, raw-syscall autonomous scan is still covered by the il2cpp-deferred
// seccomp filter, exactly as in the working hijack build.
type OpenatFn = unsafe extern "C" fn(c_int, *const c_char, c_int, c_int) -> c_int;
static mut ORIG_OPENAT: Option<OpenatFn> = None;
static mut ORIG_OPENAT_2: Option<OpenatFn> = None;

unsafe fn redirect_path_ptr(path: *const c_char) -> *const c_char {
    if path.is_null() {
        return path;
    }
    redirect_target(NR_OPENAT, path as usize) as *const c_char
}

unsafe extern "C" fn hooked_openat(dirfd: c_int, path: *const c_char, flags: c_int, mode: c_int) -> c_int {
    let np = redirect_path_ptr(path);
    if np != path {
        diag_log(NR_OPENAT, true, path as usize);
    }
    match ORIG_OPENAT {
        Some(orig) => orig(dirfd, np, flags, mode),
        None => -1,
    }
}

unsafe extern "C" fn hooked_openat_2(dirfd: c_int, path: *const c_char, flags: c_int, mode: c_int) -> c_int {
    let np = redirect_path_ptr(path);
    if np != path {
        diag_log(NR_OPENAT, true, path as usize);
    }
    match ORIG_OPENAT_2 {
        Some(orig) => orig(dirfd, np, flags, mode),
        None => -1,
    }
}

unsafe fn install_openat_hooks() {
    let names: [(*const c_char, *mut Option<OpenatFn>, usize); 2] = [
        (c"openat".as_ptr(), std::ptr::addr_of_mut!(ORIG_OPENAT), hooked_openat as usize),
        (c"__openat_2".as_ptr(), std::ptr::addr_of_mut!(ORIG_OPENAT_2), hooked_openat_2 as usize),
    ];
    let mut hooked = 0;
    for (name, slot, hook_addr) in names {
        let sym = libc::dlsym(libc::RTLD_DEFAULT, name);
        if sym.is_null() {
            continue;
        }
        if let Ok(orig) = super::interceptor_impl::hook(sym as usize, hook_addr) {
            *slot = Some(std::mem::transmute::<usize, OpenatFn>(orig));
            hooked += 1;
        }
    }
    __android_log_write(
        4,
        c"GUARDIO2".as_ptr(),
        if hooked > 0 { c"openat hooks installed".as_ptr() }
        else { c"openat hook install FAILED".as_ptr() },
    );
}

/// Arm the seccomp redirect immediately on the current (main) thread. Used by the
/// DT_NEEDED constructor path (approach B): the genuine lib__4e06__ guard runs its
/// own check A (base.apk signature) synchronously and very early -- during
/// loadLibrary("__4e06__") in attachBaseContext, BEFORE libil2cpp ever loads -- so
/// the deferred loader-hook arming (which waits for libil2cpp) is too late and the
/// guard aborts first. libhachimi's .init_array runs before lib__4e06__'s own init
/// (it is a DT_NEEDED of __4e06__), so arming here covers the guard's early
/// base.apk read; threads the guard spawns afterward inherit the filter.
pub fn arm_filter_now() {
    unsafe {
        if FILTER_ARMED.swap(true, Ordering::SeqCst) {
            return;
        }
        let ok = install_filter_prctl();
        __android_log_write(
            4,
            c"GUARDIO2".as_ptr(),
            if ok { c"filter armed early (prctl, ctor)".as_ptr() }
            else { c"filter arm FAILED (early)".as_ptr() },
        );
    }
}

unsafe extern "C" fn hooked_dlopen_ext(
    filename: *const c_char,
    flags: c_int,
    extinfo: *const c_void,
) -> *mut c_void {
    maybe_arm_filter(filename);
    match ORIG_DLOPEN_EXT {
        Some(orig) => orig(filename, flags, extinfo),
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn hooked_dlopen(filename: *const c_char, flags: c_int) -> *mut c_void {
    maybe_arm_filter(filename);
    match ORIG_DLOPEN {
        Some(orig) => orig(filename, flags),
        None => std::ptr::null_mut(),
    }
}

// Standalone (hijack) entry: prepare the redirect now, then hook BOTH loaders
// (ART uses android_dlopen_ext; native Unity code uses plain dlopen for
// libil2cpp) so the filter arms exactly when the Unity stack loads.
pub fn install_deferred_for_il2cpp() {
    // The working reference proxy arms the check-A redirect DIRECTLY and early
    // (this-thread, from JNI_OnLoad) with NO dlopen interception at all. The
    // previous implementation here inline-hooked android_dlopen_ext/dlopen (dobby
    // .text patches on the linker) to defer the prctl arm until libil2cpp loaded.
    // That loader-hook machinery -- which the reference does not use -- is the
    // divergence that crash-looped with SIGSYS. Do exactly what the reference
    // does: a single, early, this-thread arm, no linker hooks.
    static ARMED_ONCE: AtomicBool = AtomicBool::new(false);
    if ARMED_ONCE.swap(true, Ordering::SeqCst) {
        return;
    }
    install();
}
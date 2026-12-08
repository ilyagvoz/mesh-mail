//! A full disk for the acceptance run (design §19.3 step 7): a SQLite VFS
//! shim that makes every write to files under a chosen directory fail with
//! `SQLITE_FULL`, as the OS's own VFS does when a write meets `ENOSPC`.
//!
//! [`install`] registers the shim as SQLite's default VFS. It wraps the
//! default VFS of the process and hands every call on to it unchanged, so
//! until a directory is marked full nothing differs. [`set_full`] marks a
//! directory full or frees it; while it is full, each write, each growing
//! truncate and each size hint on a database, journal or WAL file under it
//! fails with `SQLITE_FULL`. Reads, locks, syncs and the WAL index (shared
//! memory) still work, as on a real full disk where the file system still
//! reads. A node's stores open their files after `install`, so their real
//! writes fail: SQLite rolls the transaction back, and the store's caller
//! sees "database or disk is full".
//!
//! Only for tests: nodes link it with their `fault-hooks` feature alone.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use rusqlite::ffi;

/// The name the shim registers under.
pub const VFS_NAME: &str = "mm-faultdisk";

/// A directory marked full at some point, with its count of refused
/// writes. Kept after it is freed, so the count can still be read.
#[derive(Debug)]
struct Dir {
    path: PathBuf,
    full: bool,
    refused: u64,
}

static DIRS: Mutex<Vec<Dir>> = Mutex::new(Vec::new());
/// How many directories are full now: zero lets writes skip the lock.
static FULL_NOW: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();

fn dirs() -> MutexGuard<'static, Vec<Dir>> {
    DIRS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Registers the shim as the default VFS, once per process. Databases
/// opened before this keep the VFS they were opened with.
pub fn install() -> Result<(), String> {
    INSTALLED.get_or_init(register).clone()
}

/// Marks `dir` full, or frees it. Files under it fail their writes while
/// it is full, those already open included.
pub fn set_full(dir: &Path, full: bool) -> Result<(), String> {
    install()?;
    let path = canonical(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut dirs = dirs();
    let i = match dirs.iter().position(|d| d.path == path) {
        Some(i) => i,
        None => {
            dirs.push(Dir {
                path,
                full: false,
                refused: 0,
            });
            dirs.len() - 1
        }
    };
    let d = &mut dirs[i];
    if d.full != full {
        d.full = full;
        if full {
            FULL_NOW.fetch_add(1, Ordering::SeqCst);
        } else {
            FULL_NOW.fetch_sub(1, Ordering::SeqCst);
        }
    }
    Ok(())
}

/// Whether `dir` is marked full now.
pub fn is_full(dir: &Path) -> bool {
    let Ok(path) = canonical(dir) else {
        return false;
    };
    dirs().iter().any(|d| d.path == path && d.full)
}

/// Writes refused under `dir` since it was first marked full.
pub fn refused_writes(dir: &Path) -> u64 {
    let Ok(path) = canonical(dir) else {
        return 0;
    };
    dirs()
        .iter()
        .find(|d| d.path == path)
        .map_or(0, |d| d.refused)
}

fn canonical(dir: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(dir).or_else(|_| std::path::absolute(dir))
}

/// The file's path with its directory resolved as the OS sees it, so a
/// symlink in either path does not hide it from [`set_full`].
fn file_path(name: &CStr) -> PathBuf {
    let p = os_path(name);
    match (p.parent(), p.file_name()) {
        (Some(parent), Some(file)) => canonical(parent).map_or(p.clone(), |d| d.join(file)),
        _ => p,
    }
}

#[cfg(unix)]
fn os_path(name: &CStr) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes()))
}

/// SQLite hands Windows paths over as UTF-8.
#[cfg(not(unix))]
fn os_path(name: &CStr) -> PathBuf {
    PathBuf::from(name.to_string_lossy().into_owned())
}

/// Whether a write to `path` must fail now; counts it if so.
fn refuse(path: Option<&Path>) -> bool {
    if FULL_NOW.load(Ordering::SeqCst) == 0 {
        return false;
    }
    let Some(path) = path else {
        return false;
    };
    let mut dirs = dirs();
    match dirs
        .iter_mut()
        .find(|d| d.full && path.starts_with(&d.path))
    {
        Some(d) => {
            d.refused += 1;
            true
        }
        None => false,
    }
}

// ----- the shim -----

/// Our part of each open file; the wrapped VFS's own file follows it.
#[repr(C)]
struct FaultFile {
    base: ffi::sqlite3_file,
    /// Owned (from `Box::into_raw`); null for a file with no name.
    path: *mut PathBuf,
}

const INNER_OFFSET: usize = std::mem::size_of::<FaultFile>().next_multiple_of(16);

/// The wrapped VFS, kept in our VFS's `pAppData`.
unsafe fn real(vfs: *mut ffi::sqlite3_vfs) -> *mut ffi::sqlite3_vfs {
    unsafe { (*vfs).pAppData.cast() }
}

unsafe fn inner(file: *mut ffi::sqlite3_file) -> *mut ffi::sqlite3_file {
    unsafe { file.cast::<u8>().add(INNER_OFFSET).cast() }
}

unsafe fn inner_methods(file: *mut ffi::sqlite3_file) -> *const ffi::sqlite3_io_methods {
    unsafe { (*inner(file)).pMethods }
}

unsafe fn path_of<'a>(file: *mut ffi::sqlite3_file) -> Option<&'a Path> {
    unsafe {
        let p = (*file.cast::<FaultFile>()).path;
        if p.is_null() {
            None
        } else {
            Some((*p).as_path())
        }
    }
}

fn register() -> Result<(), String> {
    // SAFETY: SQLite's VFS registry is thread-safe; the struct we register
    // is leaked, so it outlives every connection.
    unsafe {
        let rc = ffi::sqlite3_initialize();
        if rc != ffi::SQLITE_OK {
            return Err(format!("sqlite3_initialize: {rc}"));
        }
        let base = ffi::sqlite3_vfs_find(ptr::null());
        if base.is_null() {
            return Err("SQLite has no default VFS".into());
        }
        let name = CString::new(VFS_NAME).map_err(|e| e.to_string())?;
        if !ffi::sqlite3_vfs_find(name.as_ptr()).is_null() {
            return Ok(());
        }
        let b = &*base;
        let vfs = Box::new(ffi::sqlite3_vfs {
            iVersion: 2,
            szOsFile: c_int::try_from(INNER_OFFSET).map_err(|e| e.to_string())? + b.szOsFile,
            mxPathname: b.mxPathname,
            pNext: ptr::null_mut(),
            zName: name.into_raw(),
            pAppData: base.cast(),
            xOpen: Some(x_open),
            xDelete: Some(x_delete),
            xAccess: Some(x_access),
            xFullPathname: Some(x_full_pathname),
            xDlOpen: Some(x_dl_open),
            xDlError: Some(x_dl_error),
            xDlSym: Some(x_dl_sym),
            xDlClose: Some(x_dl_close),
            xRandomness: Some(x_randomness),
            xSleep: Some(x_sleep),
            xCurrentTime: Some(x_current_time),
            xGetLastError: Some(x_get_last_error),
            xCurrentTimeInt64: Some(x_current_time_int64),
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        });
        let rc = ffi::sqlite3_vfs_register(Box::into_raw(vfs), 1);
        if rc != ffi::SQLITE_OK {
            return Err(format!("sqlite3_vfs_register: {rc}"));
        }
    }
    Ok(())
}

unsafe extern "C" fn x_open(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    unsafe {
        let ff = file.cast::<FaultFile>();
        (*ff).base.pMethods = ptr::null();
        (*ff).path = ptr::null_mut();
        let real = real(vfs);
        let inner = inner(file);
        (*inner).pMethods = ptr::null();
        let Some(open) = (*real).xOpen else {
            return ffi::SQLITE_CANTOPEN;
        };
        let rc = open(real, name, inner, flags, out_flags);
        if rc != ffi::SQLITE_OK {
            // Our pMethods stays null, so SQLite will not close us: close
            // what the wrapped VFS left open itself.
            if let Some(close) = (*inner).pMethods.as_ref().and_then(|m| m.xClose) {
                close(inner);
            }
            return rc;
        }
        if !name.is_null() {
            (*ff).path = Box::into_raw(Box::new(file_path(CStr::from_ptr(name))));
        }
        (*ff).base.pMethods = &IO_METHODS;
        ffi::SQLITE_OK
    }
}

macro_rules! vfs_pass {
    ($name:ident, $field:ident, ($($arg:ident: $ty:ty),*) -> $ret:ty, $none:expr) => {
        unsafe extern "C" fn $name(vfs: *mut ffi::sqlite3_vfs, $($arg: $ty),*) -> $ret {
            unsafe {
                let real = real(vfs);
                match (*real).$field {
                    Some(f) => f(real, $($arg),*),
                    None => $none,
                }
            }
        }
    };
}

vfs_pass!(x_delete, xDelete, (name: *const c_char, sync_dir: c_int) -> c_int, ffi::SQLITE_IOERR_DELETE);
vfs_pass!(x_access, xAccess, (name: *const c_char, flags: c_int, out: *mut c_int) -> c_int, ffi::SQLITE_IOERR_ACCESS);
vfs_pass!(x_full_pathname, xFullPathname, (name: *const c_char, n: c_int, out: *mut c_char) -> c_int, ffi::SQLITE_CANTOPEN);
vfs_pass!(x_dl_open, xDlOpen, (name: *const c_char) -> *mut c_void, ptr::null_mut());
vfs_pass!(x_dl_error, xDlError, (n: c_int, out: *mut c_char) -> (), ());
vfs_pass!(x_dl_close, xDlClose, (handle: *mut c_void) -> (), ());
vfs_pass!(x_randomness, xRandomness, (n: c_int, out: *mut c_char) -> c_int, 0);
vfs_pass!(x_sleep, xSleep, (us: c_int) -> c_int, 0);
vfs_pass!(x_current_time, xCurrentTime, (out: *mut f64) -> c_int, ffi::SQLITE_ERROR);
vfs_pass!(x_get_last_error, xGetLastError, (n: c_int, out: *mut c_char) -> c_int, 0);
vfs_pass!(x_current_time_int64, xCurrentTimeInt64, (out: *mut ffi::sqlite3_int64) -> c_int, ffi::SQLITE_ERROR);

type DlSym = unsafe extern "C" fn(*mut ffi::sqlite3_vfs, *mut c_void, *const c_char);

unsafe extern "C" fn x_dl_sym(
    vfs: *mut ffi::sqlite3_vfs,
    handle: *mut c_void,
    symbol: *const c_char,
) -> Option<DlSym> {
    unsafe {
        let real = real(vfs);
        (*real).xDlSym.and_then(|f| f(real, handle, symbol))
    }
}

static IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 3,
    xClose: Some(io_close),
    xRead: Some(io_read),
    xWrite: Some(io_write),
    xTruncate: Some(io_truncate),
    xSync: Some(io_sync),
    xFileSize: Some(io_file_size),
    xLock: Some(io_lock),
    xUnlock: Some(io_unlock),
    xCheckReservedLock: Some(io_check_reserved_lock),
    xFileControl: Some(io_file_control),
    xSectorSize: Some(io_sector_size),
    xDeviceCharacteristics: Some(io_device_characteristics),
    xShmMap: Some(io_shm_map),
    xShmLock: Some(io_shm_lock),
    xShmBarrier: Some(io_shm_barrier),
    xShmUnmap: Some(io_shm_unmap),
    xFetch: Some(io_fetch),
    xUnfetch: Some(io_unfetch),
};

macro_rules! io_pass {
    ($name:ident, $field:ident, ($($arg:ident: $ty:ty),*) -> $ret:ty, $none:expr) => {
        unsafe extern "C" fn $name(file: *mut ffi::sqlite3_file, $($arg: $ty),*) -> $ret {
            unsafe {
                match inner_methods(file).as_ref().and_then(|m| m.$field) {
                    Some(f) => f(inner(file), $($arg),*),
                    None => $none,
                }
            }
        }
    };
}

io_pass!(io_read, xRead, (buf: *mut c_void, amt: c_int, off: ffi::sqlite3_int64) -> c_int, ffi::SQLITE_IOERR_READ);
io_pass!(io_sync, xSync, (flags: c_int) -> c_int, ffi::SQLITE_IOERR_FSYNC);
io_pass!(io_file_size, xFileSize, (size: *mut ffi::sqlite3_int64) -> c_int, ffi::SQLITE_IOERR_FSTAT);
io_pass!(io_lock, xLock, (level: c_int) -> c_int, ffi::SQLITE_IOERR_LOCK);
io_pass!(io_unlock, xUnlock, (level: c_int) -> c_int, ffi::SQLITE_IOERR_UNLOCK);
io_pass!(io_check_reserved_lock, xCheckReservedLock, (out: *mut c_int) -> c_int, ffi::SQLITE_IOERR_CHECKRESERVEDLOCK);
io_pass!(io_sector_size, xSectorSize, () -> c_int, 4096);
io_pass!(io_device_characteristics, xDeviceCharacteristics, () -> c_int, 0);
io_pass!(io_shm_map, xShmMap, (page: c_int, size: c_int, extend: c_int, out: *mut *mut c_void) -> c_int, ffi::SQLITE_IOERR_SHMMAP);
io_pass!(io_shm_lock, xShmLock, (off: c_int, n: c_int, flags: c_int) -> c_int, ffi::SQLITE_IOERR_SHMLOCK);
io_pass!(io_shm_barrier, xShmBarrier, () -> (), ());
io_pass!(io_shm_unmap, xShmUnmap, (delete: c_int) -> c_int, ffi::SQLITE_OK);
io_pass!(io_unfetch, xUnfetch, (off: ffi::sqlite3_int64, p: *mut c_void) -> c_int, ffi::SQLITE_OK);

unsafe extern "C" fn io_close(file: *mut ffi::sqlite3_file) -> c_int {
    unsafe {
        let ff = file.cast::<FaultFile>();
        let rc = match inner_methods(file).as_ref().and_then(|m| m.xClose) {
            Some(close) => close(inner(file)),
            None => ffi::SQLITE_OK,
        };
        if !(*ff).path.is_null() {
            drop(Box::from_raw((*ff).path));
            (*ff).path = ptr::null_mut();
        }
        rc
    }
}

unsafe extern "C" fn io_write(
    file: *mut ffi::sqlite3_file,
    buf: *const c_void,
    amt: c_int,
    off: ffi::sqlite3_int64,
) -> c_int {
    unsafe {
        if refuse(path_of(file)) {
            return ffi::SQLITE_FULL;
        }
        match inner_methods(file).as_ref().and_then(|m| m.xWrite) {
            Some(f) => f(inner(file), buf, amt, off),
            None => ffi::SQLITE_IOERR_WRITE,
        }
    }
}

/// A truncate that would grow the file needs space; one that shrinks it
/// frees space, and goes through.
unsafe extern "C" fn io_truncate(file: *mut ffi::sqlite3_file, size: ffi::sqlite3_int64) -> c_int {
    unsafe {
        let Some(m) = inner_methods(file).as_ref() else {
            return ffi::SQLITE_IOERR_TRUNCATE;
        };
        if FULL_NOW.load(Ordering::SeqCst) > 0 {
            let mut now: ffi::sqlite3_int64 = 0;
            let known = m
                .xFileSize
                .is_some_and(|f| f(inner(file), &mut now) == ffi::SQLITE_OK);
            // A size it cannot read may be smaller: count that as growing.
            let grows = !known || size > now;
            if grows && refuse(path_of(file)) {
                return ffi::SQLITE_FULL;
            }
        }
        match m.xTruncate {
            Some(f) => f(inner(file), size),
            None => ffi::SQLITE_IOERR_TRUNCATE,
        }
    }
}

/// A size hint asks the OS to allocate space up front: refused when full.
unsafe extern "C" fn io_file_control(
    file: *mut ffi::sqlite3_file,
    op: c_int,
    arg: *mut c_void,
) -> c_int {
    unsafe {
        if op == ffi::SQLITE_FCNTL_SIZE_HINT && refuse(path_of(file)) {
            return ffi::SQLITE_FULL;
        }
        match inner_methods(file).as_ref().and_then(|m| m.xFileControl) {
            Some(f) => f(inner(file), op, arg),
            None => ffi::SQLITE_NOTFOUND,
        }
    }
}

unsafe extern "C" fn io_fetch(
    file: *mut ffi::sqlite3_file,
    off: ffi::sqlite3_int64,
    amt: c_int,
    pp: *mut *mut c_void,
) -> c_int {
    unsafe {
        match inner_methods(file).as_ref().and_then(|m| m.xFetch) {
            Some(f) => f(inner(file), off, amt, pp),
            None => {
                // No memory map: SQLite reads the page instead.
                *pp = ptr::null_mut();
                ffi::SQLITE_OK
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, ErrorCode};

    fn open(path: &Path) -> Connection {
        let c = Connection::open(path).unwrap();
        let _: String = c
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .unwrap();
        c.execute_batch("PRAGMA synchronous = FULL; CREATE TABLE IF NOT EXISTS t (k INTEGER PRIMARY KEY, v BLOB);")
            .unwrap();
        c
    }

    fn count(c: &Connection) -> i64 {
        c.query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap()
    }

    /// A full directory fails a store's writes with SQLITE_FULL, rolls the
    /// transaction back whole, keeps the file sound, and takes writes
    /// again once freed: on the open connection and after a reopen.
    #[test]
    fn full_dir_fails_writes_and_recovers() {
        install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let mut c = open(&path);
        let d = open(&other.path().join("d.db"));
        c.execute("INSERT INTO t (k, v) VALUES (1, x'01')", [])
            .unwrap();

        set_full(dir.path(), true).unwrap();
        assert!(is_full(dir.path()));
        // Big enough to spill past the page cache and need new pages.
        let err = {
            let tx = c.transaction().unwrap();
            let mut failed = None;
            for k in 2..200 {
                if let Err(e) = tx.execute("INSERT INTO t (k, v) VALUES (?1, zeroblob(8000))", [k])
                {
                    failed = Some(e);
                    break;
                }
            }
            match failed {
                Some(e) => e,
                None => tx.commit().unwrap_err(),
            }
        };
        assert_eq!(err.sqlite_error_code(), Some(ErrorCode::DiskFull), "{err}");
        // A one-row write fails too, and another directory's does not.
        let err = c
            .execute("INSERT INTO t (k, v) VALUES (500, x'05')", [])
            .unwrap_err();
        assert_eq!(err.sqlite_error_code(), Some(ErrorCode::DiskFull), "{err}");
        d.execute("INSERT INTO t (k, v) VALUES (1, x'01')", [])
            .unwrap();
        assert!(refused_writes(dir.path()) > 0);
        assert_eq!(refused_writes(other.path()), 0);
        // Reads still work and show none of the failed writes.
        assert_eq!(count(&c), 1);

        set_full(dir.path(), false).unwrap();
        c.execute("INSERT INTO t (k, v) VALUES (2, x'02')", [])
            .unwrap();
        assert_eq!(count(&c), 2);
        let ok: String = c
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
        drop(c);
        let c = open(&path);
        assert_eq!(count(&c), 2);
    }
}

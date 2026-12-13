// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error handling and exit codes. Fatal errors unwind the stack with a
//! `RarExit` payload, which is caught at the top level.

use crate::ui::{ui_alarm, ui_msg, UiAlarm, UiMessage};
use std::cell::RefCell;
#[cfg(unix)]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, Ordering};

pub const EXIT_SUCCESS: i32 = 0;
pub const EXIT_WARNING: i32 = 1;
pub const EXIT_FATAL: i32 = 2;
pub const EXIT_CRC_ERROR: i32 = 3;
pub const EXIT_LOCKED: i32 = 4;
pub const EXIT_WRITE_ERROR: i32 = 5;
pub const EXIT_OPEN_ERROR: i32 = 6;
pub const EXIT_USAGE: i32 = 7;
pub const EXIT_NO_MEMORY: i32 = 8;
pub const EXIT_CREATE_ERROR: i32 = 9;
pub const EXIT_NO_FILES: i32 = 10;
pub const EXIT_BAD_PASSWORD: i32 = 11;
pub const EXIT_READ_ERROR: i32 = 12;
pub const EXIT_BAD_ARCHIVE: i32 = 13;
pub const EXIT_DELETE_ERROR: i32 = 14;
pub const EXIT_INTERRUPTED: i32 = 255;

/// Panic payload used to abort processing with an exit code.
#[derive(Debug, Clone, Copy)]
pub struct RarExit(pub i32);

struct ErrorHandler {
    exit_code: i32,
    err_count: u32,
    silent: bool,
    read_err_ignore_all: bool,
    last_os_error: Option<String>,
}

thread_local! {
    static EH: RefCell<ErrorHandler> = const { RefCell::new(ErrorHandler {
        exit_code: EXIT_SUCCESS,
        err_count: 0,
        silent: false,
        read_err_ignore_all: false,
        last_os_error: None,
    }) };
}

pub fn clean() {
    EH.with(|e| {
        let mut e = e.borrow_mut();
        e.exit_code = EXIT_SUCCESS;
        e.err_count = 0;
        e.silent = false;
        e.read_err_ignore_all = false;
    });
}

/// Exit code and error count, saved to undo errors of a trial operation.
pub fn error_state() -> (i32, u32) {
    EH.with(|e| {
        let e = e.borrow();
        (e.exit_code, e.err_count)
    })
}

pub fn restore_error_state(state: (i32, u32)) {
    EH.with(|e| {
        let mut e = e.borrow_mut();
        e.exit_code = state.0;
        e.err_count = state.1;
    })
}

pub fn set_silent(mode: bool) {
    EH.with(|e| e.borrow_mut().silent = mode);
}

pub fn is_silent() -> bool {
    EH.with(|e| e.borrow().silent)
}

pub fn get_error_code() -> i32 {
    EH.with(|e| e.borrow().exit_code)
}

pub fn get_error_count() -> u32 {
    EH.with(|e| e.borrow().err_count)
}

pub fn set_error_code(code: i32) {
    crate::console::capture_event(crate::console::CapturedEvent::ErrorCode(code));
    EH.with(|e| {
        let mut e = e.borrow_mut();
        match code {
            EXIT_WARNING | EXIT_INTERRUPTED => {
                if e.exit_code == EXIT_SUCCESS {
                    e.exit_code = code;
                }
            }
            EXIT_CRC_ERROR => {
                if e.exit_code != EXIT_BAD_PASSWORD && e.exit_code != EXIT_OPEN_ERROR {
                    e.exit_code = code;
                }
            }
            EXIT_FATAL => {
                if e.exit_code == EXIT_SUCCESS || e.exit_code == EXIT_WARNING {
                    e.exit_code = EXIT_FATAL;
                }
            }
            _ => e.exit_code = code,
        }
        e.err_count += 1;
    });
}

/// Remember the last OS error to report it with `sys_err_msg`.
pub fn set_os_error(err: &std::io::Error) {
    let mut s = err.to_string();
    if let Some(p) = s.find(" (os error") {
        s.truncate(p);
    }
    EH.with(|e| e.borrow_mut().last_os_error = Some(s));
}

pub fn clear_os_error() {
    EH.with(|e| e.borrow_mut().last_os_error = None);
}

pub fn get_sys_err_msg() -> Option<String> {
    EH.with(|e| e.borrow().last_os_error.clone())
}

pub fn sys_err_msg() {
    if let Some(m) = get_sys_err_msg() {
        ui_msg(UiMessage::SysErrMsg(m));
    }
}

/// Abort processing with the specified exit code.
pub fn exit(code: i32) -> ! {
    ui_alarm(UiAlarm::Error);
    throw(code)
}

pub fn throw(code: i32) -> ! {
    if code != EXIT_SUCCESS {
        if code == EXIT_USAGE {
            crate::console::mprintf("\n");
        } else {
            crate::console::mprintf(&crate::wfmt!("\n%s\n", crate::messages::MSG_PROG_ABORTED));
        }
    }
    set_error_code(code);
    std::panic::resume_unwind(Box::new(RarExit(code)))
}

pub fn memory_error() -> ! {
    memory_error_msg();
    exit(EXIT_NO_MEMORY)
}

/// Out of memory condition: report and abort without
/// "Program aborted" message.
pub fn bad_alloc() -> ! {
    memory_error_msg();
    std::panic::resume_unwind(Box::new(RarExit(EXIT_NO_MEMORY)))
}

pub fn memory_error_msg() {
    ui_msg(UiMessage::Memory);
    set_error_code(EXIT_NO_MEMORY);
}

pub fn open_error(name: &str) -> ! {
    open_error_msg("", name);
    exit(EXIT_OPEN_ERROR)
}

pub fn open_error_msg(arc: &str, name: &str) {
    ui_msg(UiMessage::FileOpen(arc.into(), name.into()));
    sys_err_msg();
    set_error_code(EXIT_OPEN_ERROR);
    // Keep responsive if many files cannot be opened.
    wait();
}

pub fn close_error(name: &str) {
    ui_msg(UiMessage::FileClose(name.into()));
    sys_err_msg();
    set_error_code(EXIT_FATAL);
}

pub fn read_error(name: &str) -> ! {
    read_error_msg("", name);
    exit(EXIT_READ_ERROR)
}

pub fn read_error_msg(arc: &str, name: &str) {
    ui_msg(UiMessage::FileRead(arc.into(), name.into()));
    sys_err_msg();
    set_error_code(EXIT_READ_ERROR);
}

/// Returns (ignore, retry, quit).
pub fn ask_repeat_read(name: &str) -> (bool, bool, bool) {
    set_error_code(EXIT_READ_ERROR);
    if !is_silent() {
        ui_msg(UiMessage::FileRead(String::new(), name.into()));
        sys_err_msg();
        if EH.with(|e| e.borrow().read_err_ignore_all) {
            return (true, false, false);
        }
        let (ignore, all, retry, quit) = crate::ui::ui_ask_repeat_read(name);
        if all {
            EH.with(|e| e.borrow_mut().read_err_ignore_all = true);
            return (true, retry, quit);
        }
        return (ignore, retry, quit);
    }
    (true, false, false)
}

pub fn write_error(arc: &str, name: &str) -> ! {
    write_error_msg(arc, name);
    exit(EXIT_WRITE_ERROR)
}

pub fn write_error_msg(arc: &str, name: &str) {
    ui_msg(UiMessage::FileWrite(arc.into(), name.into()));
    sys_err_msg();
    set_error_code(EXIT_WRITE_ERROR);
}

pub fn ask_repeat_write(name: &str, disk_full: bool) -> bool {
    if !is_silent() {
        sys_err_msg();
        return crate::ui::ui_ask_repeat_write(name, disk_full);
    }
    false
}

pub fn seek_error(name: &str) -> ! {
    ui_msg(UiMessage::FileSeek(name.into()));
    sys_err_msg();
    exit(EXIT_FATAL)
}

pub fn general_err_msg(msg: &str) {
    ui_msg(UiMessage::GeneralErrMsg(msg.into()));
    sys_err_msg();
}

pub fn create_error_msg(arc: &str, name: &str) {
    ui_msg(UiMessage::FileCreate(arc.into(), name.into()));
    sys_err_msg();
    set_error_code(EXIT_CREATE_ERROR);
}

pub fn arc_broken_msg(arc: &str) {
    ui_msg(UiMessage::ArcBroken(arc.into()));
    set_error_code(EXIT_CRC_ERROR);
}

pub fn checksum_failed_msg(arc: &str, name: &str) {
    ui_msg(UiMessage::Checksum(arc.into(), name.into()));
    set_error_code(EXIT_CRC_ERROR);
}

pub fn unknown_method_msg(arc: &str, name: &str) {
    ui_msg(UiMessage::UnknownMethod(arc.into(), name.into()));
    set_error_code(EXIT_FATAL);
}

static USER_BREAK: AtomicBool = AtomicBool::new(false);
static MAIN_EXIT: AtomicBool = AtomicBool::new(false);
static DISABLE_SHUTDOWN: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static BREAK_COUNT: AtomicU32 = AtomicU32::new(0);

pub fn user_break() -> bool {
    USER_BREAK.load(Ordering::SeqCst)
}

pub fn is_shutdown_enabled() -> bool {
    !DISABLE_SHUTDOWN.load(Ordering::SeqCst)
}

/// Main thread completed and does not need a break handler to wait.
pub fn set_main_exit() {
    MAIN_EXIT.store(true, Ordering::SeqCst);
}

/// Ctrl+C or termination request handler.
pub fn process_signal() {
    USER_BREAK.store(true, Ordering::SeqCst);
    DISABLE_SHUTDOWN.store(true, Ordering::SeqCst);
    // Windows handler runs in a separate thread, so it can print and
    // let the main thread to delete incomplete files and quit.
    #[cfg(windows)]
    {
        crate::console::mprintf(crate::messages::MSG_BREAK);
        for _ in 0..50 {
            if MAIN_EXIT.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        std::process::exit(EXIT_INTERRUPTED);
    }
    // Unix signal handler interrupts the main code, so only set the flag
    // and let wait() close files and quit. Exit immediately if user
    // continues to press Ctrl+C.
    #[cfg(unix)]
    {
        crate::unix_signal::write_stdout(crate::messages::MSG_BREAK);
        if BREAK_COUNT.fetch_add(1, Ordering::SeqCst) >= 1 {
            crate::unix_signal::exit_now(EXIT_INTERRUPTED);
        }
    }
}

/// Install or remove Ctrl+C and termination handlers.
pub fn set_signal_handlers(enable: bool) {
    #[cfg(windows)]
    crate::win32::set_ctrl_handler(enable);
    #[cfg(unix)]
    crate::unix_signal::set_handlers(enable);
    #[cfg(not(any(unix, windows)))]
    let _ = enable;
}

/// Called periodically during long operations. Quits on user break and
/// makes pauses requested by -ri switch.
pub fn wait() {
    if user_break() {
        exit(EXIT_INTERRUPTED);
    }
    #[cfg(windows)]
    {
        crate::windows_sys::wait();
        crate::win32::keep_system_awake();
    }
}

/// Run `f` catching `RarExit` unwinding. Other panics are reported as
/// fatal errors. Returns the final error code.
pub fn run_catching<F: FnOnce()>(f: F) -> i32 {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    // Install the hook once, so repeated calls do not chain hooks.
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if info.payload().downcast_ref::<RarExit>().is_none() {
                prev(info);
            }
        }));
    });
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => {}
        Err(e) => {
            if let Some(RarExit(code)) = e.downcast_ref::<RarExit>() {
                set_error_code(*code);
            } else {
                set_error_code(EXIT_FATAL);
            }
        }
    }
    get_error_code()
}

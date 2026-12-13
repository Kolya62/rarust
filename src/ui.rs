// SPDX-License-Identifier: MIT OR Apache-2.0

//! Console user interface: messages, prompts and progress.

use crate::console::{ask, eprintf, getwstr, mprintf};
use crate::messages::*;
use crate::wfmt;
use std::cell::Cell;

/// UI messages.
#[derive(Clone, Debug)]
pub enum UiMessage {
    SysErrMsg(String),
    GeneralErrMsg(String),
    IncErrCount,
    Checksum(String, String),
    ChecksumEnc(String, String),
    ChecksumPacked(String, String),
    BadPsw(String, String),
    WaitBadPsw(String, String),
    Memory,
    FileOpen(String, String),
    FileCreate(String, String),
    FileClose(String),
    FileSeek(String),
    FileRead(String, String),
    FileWrite(String, String),
    FileDelete(String, String),
    FileRename(String, String, String),
    FileAttr(String, String),
    FileCopy(String, String, String),
    FileCopyHint(String),
    DirCreate(String, String),
    SLinkCreate(String, String),
    HLinkCreate(String),
    NoLinkTarget,
    NeedAdmin,
    StreamBroken(String, String),
    StreamUnknown(String, String),
    AclSet(String, String),
    AclBroken(String, String),
    AclUnknown(String, String),
    ArcBroken(String),
    HeaderBroken(String),
    MainHeaderBroken(String),
    FHeaderBroken(String, String),
    SubHeaderBroken(String),
    SubHeaderUnknown(String),
    SubHeaderDataBroken(String, String),
    RRDamaged(String),
    UnknownMethod(String, String),
    UnknownEncMethod(String, String, String),
    Renaming(String, String, String),
    NewerRar(String),
    RecVolDiffSets(String, String),
    RecVolAllExist,
    Reconstructing,
    RecVolCannotFix,
    ExtrDictOutMem(String, u32),
    UnexpEof(String),
    TruncService(String, String),
    BadArchive(String),
    CmtBroken(String),
    InvalidName(String, String),
    NewRarFormat(String),
    NoFilesToExtract(String),
    MissingVol(String),
    NeedPrevVol(String, String),
    UnknownExtra(String, String),
    CorruptExtra(String, String, String),
    IncompatSwitch(String, u32),
    PathTooLong(String, String, String),
    DirScan(String),
    UOwnerBroken(String, String),
    UOwnerGetOwnerId(String, String),
    UOwnerGetGroupId(String, String),
    UOwnerSet(String, String),
    ULinkRead(String),
    ULinkExist(String),
    DirNameExists,
    TruncPsw(u32),
    AdjustValue(String, String),
    SkipUnsafeLink(String, String),
    MsgString(String),
    CorrectingName(String),
    MsgBadArchive(String),
    Creating(String),
    MsgRenaming(String, String),
    RecVolCalcChecksum,
    RecVolFound(u32),
    RecVolMissing(u32),
    MsgMissingVol(String),
    MsgReconstructing,
    MsgChecksum(String),
    SkipEncArc(String),
    RRTestingStart,
    DelAddedFile(String, bool),
}

thread_local! {
    static ANY_MESSAGE_DISPLAYED: Cell<bool> = const { Cell::new(false) };
    static SOUND_ON: Cell<bool> = const { Cell::new(false) };
}

/// Log an error message to stderr.
fn log(s: &str) {
    eprintf(s);
}

pub fn sound_on() -> bool {
    SOUND_ON.with(|s| s.get())
}

pub fn ui_init(sound: bool) {
    SOUND_ON.with(|s| s.set(sound));
}

pub fn ui_msg(m: UiMessage) {
    use UiMessage::*;
    if !crate::console::capture_event(crate::console::CapturedEvent::MessageShown) {
        ANY_MESSAGE_DISPLAYED.with(|a| a.set(true));
    }
    match m {
        SysErrMsg(s) | GeneralErrMsg(s) => log(&wfmt!("\n%s", s)),
        IncErrCount => {}
        Checksum(_, n) => log(&wfmt!(MSG_CRC_FAILED, n)),
        ChecksumEnc(_, n) => log(&wfmt!(MSG_ENCR_BAD_CRC, n)),
        ChecksumPacked(a, n) => log(&wfmt!(MSG_DATA_BAD_CRC, n, a)),
        BadPsw(_, n) => log(&wfmt!(MSG_WRONG_FILE_PASSWORD, n)),
        WaitBadPsw(_, _) => log(MSG_WRONG_PASSWORD),
        Memory => {
            mprintf("\n");
            log(MSG_ERR_OUT_MEM);
        }
        FileOpen(_, n) => log(&wfmt!(MSG_CANNOT_OPEN, n)),
        FileCreate(_, n) => log(&wfmt!(MSG_CANNOT_CREATE, n)),
        FileClose(n) => log(&wfmt!(MSG_ERR_F_CLOSE, n)),
        FileSeek(n) => log(&wfmt!(MSG_ERR_SEEK, n)),
        FileRead(_, n) => {
            mprintf("\n");
            log(&wfmt!(MSG_ERR_READ, n));
        }
        FileWrite(_, n) => log(&wfmt!(MSG_ERR_WRITE, n)),
        FileDelete(_, n) => log(&wfmt!(MSG_CANNOT_DELETE, n)),
        FileRename(_, a, b) => log(&wfmt!(MSG_ERR_RENAME, a, b)),
        FileAttr(_, n) => {
            if cfg!(unix) {
                log(&wfmt!(MSG_ERR_CHANGE_PERM, n))
            } else {
                log(&wfmt!(MSG_ERR_CHANGE_ATTR, n))
            }
        }
        FileCopy(_, a, b) => log(&wfmt!(MSG_COPY_ERROR, a, b)),
        FileCopyHint(_) => {
            log(MSG_COPY_ERROR_HINT);
            mprintf("     ");
        }
        DirCreate(_, n) => log(&wfmt!(MSG_EXTR_ERR_MK_DIR, n)),
        SLinkCreate(_, n) => log(&wfmt!(MSG_ERR_CREATE_LNK_S, n)),
        HLinkCreate(n) => log(&wfmt!(MSG_ERR_CREATE_LNK_H, n)),
        NeedAdmin => log(MSG_NEED_ADMIN),
        StreamBroken(_, n) => log(&wfmt!(MSG_STREAM_BROKEN, n)),
        StreamUnknown(_, n) => log(&wfmt!(MSG_STREAM_UNKNOWN, n)),
        AclSet(_, n) => log(&wfmt!(MSG_ACL_SET_ERROR, n)),
        AclBroken(_, n) => log(&wfmt!(MSG_ACL_BROKEN, n)),
        AclUnknown(_, n) => log(&wfmt!(MSG_ACL_UNKNOWN, n)),
        NoLinkTarget => {
            log(MSG_ERR_LNK_TARGET);
            mprintf("     ");
        }
        ArcBroken(_) => {
            mprintf("\n");
            log(MSG_ERR_BROKEN_ARC);
        }
        HeaderBroken(_) => log(MSG_HEADER_BROKEN),
        MainHeaderBroken(_) => log(MSG_MAIN_HEADER_BROKEN),
        FHeaderBroken(_, n) => log(&wfmt!(MSG_LOG_FILE_HEAD, n)),
        SubHeaderBroken(_) => log(MSG_SUB_HEAD_CORRUPT),
        SubHeaderUnknown(_) => log(MSG_SUB_HEAD_UNKNOWN),
        SubHeaderDataBroken(_, n) => log(&wfmt!(MSG_SUB_HEAD_DATA_CRC, n)),
        RRDamaged(_) => log(MSG_RR_DAMAGED),
        UnknownMethod(_, n) => log(&wfmt!(MSG_UNKNOWN_METH, n)),
        UnknownEncMethod(_, n, info) => {
            let msg = wfmt!(MSG_UNK_ENC_METHOD, n);
            log(&wfmt!("%s: %s", msg, info));
        }
        Renaming(_, a, b) => log(&wfmt!(MSG_RENAMING, a, b)),
        NewerRar(_) => log(MSG_NEWER_RAR),
        RecVolDiffSets(a, b) => log(&wfmt!(MSG_REC_VOL_DIFF_SETS, a, b)),
        RecVolAllExist => mprintf(MSG_REC_VOL_ALL_EXIST),
        Reconstructing => mprintf(MSG_RECONSTRUCTING),
        RecVolCannotFix => mprintf(MSG_REC_VOL_CANNOT_FIX),
        ExtrDictOutMem(_, n) => log(&wfmt!(MSG_EXTR_DICT_OUT_MEM, n)),
        UnexpEof(_) => log(MSG_LOG_UNEXP_EOF),
        TruncService(_, t) => {
            let ty = if t == "QO" {
                Some(MSG_HEADER_QO)
            } else if t == "RR" {
                Some(MSG_HEADER_RR)
            } else {
                None
            };
            if let Some(ty) = ty {
                log(&wfmt!(MSG_TRUNC_SERVICE, ty));
            }
        }
        BadArchive(a) => log(&wfmt!(MSG_BAD_ARC, a)),
        CmtBroken(_) => log(MSG_LOG_COMM_BRK),
        InvalidName(_, n) => {
            log(&wfmt!(MSG_INVALID_NAME, n));
            mprintf("\n");
        }
        NewRarFormat(_) => log(MSG_NEW_RAR_FORMAT),
        NoFilesToExtract(_) => mprintf(MSG_EXTR_NO_FILES),
        MissingVol(n) => {
            log(&wfmt!(MSG_ABS_NEXT_VOL, n));
            mprintf("     ");
        }
        NeedPrevVol(_, n) => log(&wfmt!(MSG_UNP_CANNOT_MERGE, n)),
        UnknownExtra(_, n) => log(&wfmt!(MSG_UNKNOWN_EXTRA, n)),
        CorruptExtra(_, a, b) => log(&wfmt!(MSG_CORRUPT_EXTRA, a, b)),
        IncompatSwitch(s, n) => mprintf(&wfmt!(MSG_INCOMPAT_SWITCH, s, n)),
        PathTooLong(a, b, c) => {
            log(&wfmt!("\n%s%s%s", a, b, c));
            log(MSG_PATH_TOO_LONG);
        }
        DirScan(n) => log(&wfmt!(MSG_SCAN_ERROR, n)),
        UOwnerBroken(_, n) => log(&wfmt!(MSG_OWNERS_BROKEN, n)),
        UOwnerGetOwnerId(_, n) => log(&wfmt!(MSG_ERR_GET_OWNER_ID, n)),
        UOwnerGetGroupId(_, n) => log(&wfmt!(MSG_ERR_GET_GROUP_ID, n)),
        UOwnerSet(_, n) => log(&wfmt!(MSG_SET_OWNERS_ERROR, n)),
        ULinkRead(n) => log(&wfmt!(MSG_ERR_LNK_READ, n)),
        ULinkExist(n) => log(&wfmt!(MSG_SYM_LINK_EXISTS, n)),
        DirNameExists => log(MSG_DIR_NAME_EXISTS),
        TruncPsw(n) => {
            eprintf(&wfmt!(MSG_TRUNC_PSW, n));
            eprintf("\n");
        }
        AdjustValue(a, b) => log(&wfmt!(MSG_ADJUST_VALUE, a, b)),
        SkipUnsafeLink(a, b) => log(&wfmt!(MSG_SKIP_UNSAFE_LINK, a, b)),
        MsgString(s) => mprintf(&wfmt!("\n%s", s)),
        CorrectingName(_) => log(MSG_CORRECTING_NAME),
        MsgBadArchive(a) => mprintf(&wfmt!(MSG_BAD_ARC, a)),
        Creating(n) => mprintf(&wfmt!(MSG_CREATING, n)),
        MsgRenaming(a, b) => mprintf(&wfmt!(MSG_RENAMING, a, b)),
        RecVolCalcChecksum => mprintf(MSG_CALC_CRC_ALL_VOL),
        RecVolFound(n) => mprintf(&wfmt!(MSG_REC_VOL_FOUND, n)),
        RecVolMissing(n) => mprintf(&wfmt!(MSG_REC_VOL_MISSING, n)),
        MsgMissingVol(n) => mprintf(&wfmt!(MSG_ABS_NEXT_VOL, n)),
        MsgReconstructing => mprintf(MSG_RECONSTRUCTING),
        MsgChecksum(n) => mprintf(&wfmt!(MSG_CRC_FAILED, n)),
        SkipEncArc(n) => log(&wfmt!(MSG_SKIP_ENC_ARC, n)),
        RRTestingStart => mprintf(&wfmt!("%s      ", MSG_TESTING_RR)),
        DelAddedFile(_, _) => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UiAlarm {
    Error,
    Info,
    Question,
}

pub fn ui_alarm(_t: UiAlarm) {
    if SOUND_ON.with(|s| s.get()) {
        eprintf("\x07");
    }
}

pub fn set_message_displayed() {
    ANY_MESSAGE_DISPLAYED.with(|a| a.set(true));
}

pub fn ui_eol_after_msg() {
    if crate::console::capture_event(crate::console::CapturedEvent::EolAfterMessage) {
        return;
    }
    if ANY_MESSAGE_DISPLAYED.with(|a| a.get()) {
        ANY_MESSAGE_DISPLAYED.with(|a| a.set(false));
        mprintf("\n");
    }
}

pub fn ui_start_archive_extract(extract: bool, arc_name: &str) {
    mprintf(&wfmt!(if extract { MSG_EXTRACTING } else { MSG_EXTR_TEST }, arc_name));
}

pub fn to_percent(n1: i64, n2: i64) -> i32 {
    if n2 < n1 {
        return 100;
    }
    to_percent_unlim(n1, n2)
}

pub fn to_percent_unlim(n1: i64, n2: i64) -> i32 {
    if n2 == 0 {
        return 0;
    }
    (n1 as i128 * 100 / n2 as i128) as i32
}

pub fn ui_extract_progress(cur_file: i64, total_file: i64, cur: i64, total: i64) {
    let p = if total != 0 { to_percent(cur, total) } else { to_percent(cur_file, total_file) };
    mprintf(&wfmt!("\x08\x08\x08\x08%3d%%", p));
}

pub fn ui_ask_next_volume(vol_name: &str) -> bool {
    eprintf(&wfmt!(MSG_ASK_NEXT_VOL, vol_name));
    ask(MSG_CONTINUE_QUIT) != 2
}

/// Returns (ignore, all, retry, quit).
pub fn ui_ask_repeat_read(_name: &str) -> (bool, bool, bool, bool) {
    eprintf(MSG_ERR_READ_INFO);
    let code = ask(MSG_IGNORE_ALL_RETRY_QUIT);
    let ignore = code == 1;
    let all = code == 2;
    let quit = code == 4;
    let retry = !ignore && !all && !quit;
    (ignore || all, all, retry, quit)
}

pub fn ui_ask_repeat_write(name: &str, disk_full: bool) -> bool {
    mprintf("\n");
    log(&wfmt!(if disk_full { MSG_NOT_ENOUGH_DISK } else { MSG_ERR_WRITE }, name));
    ask(MSG_RETRY_ABORT) == 1
}

pub fn ui_dict_limit(file_name: &str, dict: u64, max_dict: u64) -> bool {
    mprintf(&wfmt!("\n%s", file_name));
    const GB: u64 = 1024 * 1024 * 1024;
    let dict = dict / GB + if !dict.is_multiple_of(GB) { 1 } else { 0 };
    let max_dict = max_dict / GB;
    mprintf(&wfmt!(MSG_DICT_NOT_ALLOWED, dict as u32, max_dict as u32, dict as u32));
    mprintf(&wfmt!(MSG_DICT_EXTR_ANYWAY, dict as u32, dict as u32));
    mprintf("\n");
    false
}

pub fn ui_get_month_name(m: u32) -> &'static str {
    const N: [&str; 12] = [
        MSG_MONTH_JAN, MSG_MONTH_FEB, MSG_MONTH_MAR, MSG_MONTH_APR, MSG_MONTH_MAY, MSG_MONTH_JUN, MSG_MONTH_JUL, MSG_MONTH_AUG, MSG_MONTH_SEP,
        MSG_MONTH_OCT, MSG_MONTH_NOV, MSG_MONTH_DEC,
    ];
    N.get(m as usize).copied().unwrap_or("")
}

pub fn ui_get_week_day_name(d: u32) -> &'static str {
    const N: [&str; 7] = [MSG_WEEK_DAY_SUN, MSG_WEEK_DAY_MON, MSG_WEEK_DAY_TUE, MSG_WEEK_DAY_WED, MSG_WEEK_DAY_THU, MSG_WEEK_DAY_FRI, MSG_WEEK_DAY_SAT];
    N.get(d as usize).copied().unwrap_or("")
}

/// Results of overwrite prompt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AskReplace {
    Replace,
    Skip,
    ReplaceAll,
    SkipAll,
    Rename,
    RenameAuto,
    Cancel,
}

pub const UIASKREP_F_NORENAME: u32 = 1;
pub const UIASKREP_F_EXCHSRCDEST: u32 = 2;
pub const UIASKREP_F_SRCFOLDER: u32 = 0x10;

/// Ask user about replacing existing file. Returns choice and possibly
/// a new name entered by user.
pub fn ui_ask_replace(name: &mut String, file_size: Option<i64>, file_time: Option<&crate::time_ops::RarTime>, flags: u32) -> AskReplace {
    let mut fd = crate::find::FindData::default();
    crate::find::fast_find(name, &mut fd, false);
    let size1 = fd.size.to_string();
    let date1 = fd.mtime.get_text(false);
    match (file_size, file_time) {
        (Some(sz), Some(tm)) => {
            let size2 = sz.to_string();
            let date2 = tm.get_text(false);
            if flags & UIASKREP_F_EXCHSRCDEST == 0 {
                eprintf(&wfmt!(MSG_ASK_REPLACE, name.as_str(), size1, date1, size2, date2));
            } else {
                eprintf(&wfmt!(MSG_ASK_REPLACE, name.as_str(), size2, date2, size1, date1));
            }
        }
        _ => {
            eprintf("\n");
            eprintf(&wfmt!(MSG_ASK_OVERWRITE, name.as_str()));
        }
    }
    let allow_rename = flags & UIASKREP_F_NORENAME == 0;
    let mut choice;
    loop {
        choice = ask(if allow_rename { MSG_YES_NO_ALL_REN_Q } else { MSG_YES_NO_ALL_Q });
        if choice != 0 {
            break;
        }
    }
    match choice {
        1 => return AskReplace::Replace,
        2 => return AskReplace::Skip,
        3 => return AskReplace::ReplaceAll,
        4 => return AskReplace::SkipAll,
        _ => {}
    }
    if allow_rename && choice == 5 {
        mprintf(MSG_ASK_NEW_NAME);
        *name = getwstr();
        return AskReplace::Rename;
    }
    AskReplace::Cancel
}

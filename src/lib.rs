#![cfg(all(windows, target_arch = "x86_64"))]

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{MaybeUninit, transmute};
use std::ptr::{self, null};
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::HINSTANCE;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::BOOL;

mod profiles;

use profiles::{PROFILES, Profile};

const BOTTOM_INFO_DATA_FLAGS: usize = 0x70;
const BOTTOM_INFO_FLAGS: usize = 0x90;
const ELEMENT_ITEM: usize = 0x40;

// Bit 15 is unused in the older BottomInfo::Data::Flag layout.
const DELETED: u16 = 0x8000;

const HISTORY_OWNER: usize = 0x10;
const ITEM_HISTORY: usize = 0x10;

const FLAGS: usize = 0x28;
const MEDIA: usize = 0x60;
const MEDIA_TTL: usize = 0x20;
const TEXT: usize = 0x30;
const TTL: usize = 0xdc;
const VIEW_ONCE_TTL: i64 = 0x7fff_ffff;

const EPHEMERAL: u64 = 1 << 63;
const FAKE_HISTORY_ITEM: u64 = 1 << 31;
const HISTORY_ENTRY: u64 = 1 << 29;
const LOCAL: u64 = 1 << 30;
const OUTGOING: u64 = 1 << 11;

const EXCLUDED_FLAGS: u64 = OUTGOING | LOCAL | FAKE_HISTORY_ITEM | EPHEMERAL;

static ACTIVE: OnceLock<(usize, &Profile)> = OnceLock::new();
static ORIGINAL_APPLY_CONTENT: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_CLEAR_MEDIA: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_DROP: AtomicUsize = AtomicUsize::new(0);
static RETAINED: OnceLock<Mutex<HashMap<usize, RetainedKind>>> = OnceLock::new();

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedKind {
    Message,
    AnchoredEphemeral,
}

#[repr(C)]
struct Items {
    begin: *mut *mut u8,
    end: *mut *mut u8,
    _capacity: *mut *mut u8,
}

impl Items {
    unsafe fn retain(&mut self, mut keep: impl FnMut(*mut u8) -> bool) {
        unsafe {
            let mut read = self.begin;
            let mut write = read;
            while read != self.end {
                let item = read.read();
                if keep(item) {
                    if write != read {
                        write.write(item);
                    }
                    write = write.add(1);
                }
                read = read.add(1);
            }
            self.end = write;
        }
    }
}

#[repr(C)]
struct QString {
    _allocation: *mut c_void,
    data: *const u16,
    len: usize,
}

/// # Safety
/// Called by the Windows DLL loader while the launcher holds the client's
/// primary thread at the executable entry point.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(_: HINSTANCE, reason: u32, _: *mut c_void) -> BOOL {
    const DLL_PROCESS_ATTACH: u32 = 1;

    if reason != DLL_PROCESS_ATTACH {
        return 1;
    }

    unsafe {
        let base = GetModuleHandleW(null()).cast::<u8>();
        (!base.is_null() && install(base)) as BOOL
    }
}

unsafe fn install(base: *mut u8) -> bool {
    unsafe {
        const SLOT_SIZE: usize = 32;

        let header = base.add(0x3c).cast::<u32>().read() as usize;
        if header > 0x1000 - 84 {
            return false;
        }

        let timestamp = base.add(header + 8).cast::<u32>().read_unaligned();
        let image_size = base.add(header + 80).cast::<u32>().read_unaligned() as usize;

        let mut matches = PROFILES.iter().filter(|profile| {
            profile.timestamp == timestamp
                && profile.image_size == image_size
                && profile.hooks.iter().all(|(rva, bytes, _)| {
                    slice::from_raw_parts(base.add(*rva), bytes.len()) == bytes
                })
        });
        let Some(profile) = matches.next() else {
            return false;
        };
        if matches.next().is_some() {
            return false;
        }

        let hooks = profile.hooks;

        // Relative x64 calls and jumps need an executable page within 2 GiB.
        let image_end = (base as usize + image_size).next_multiple_of(0x10000);
        let mut thunks = ptr::null_mut::<u8>();
        for offset in (0..0x4000000).step_by(0x10000) {
            thunks = VirtualAlloc(
                (image_end + offset) as *const c_void,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
            .cast();
            if !thunks.is_null() {
                break;
            }
        }
        if thunks.is_null() {
            return false;
        }

        emit_jump(thunks, &[], filter_deleted_items as *const () as usize);
        emit_jump(
            thunks.add(SLOT_SIZE),
            &[],
            bottom_info_data as *const () as usize,
        );

        // Forward BottomInfo* as the fourth argument (r13 or rsi).
        let bottom_info_argument = if profile.bottom_info_member.is_some() {
            [0x49, 0x89, 0xf1]
        } else {
            [0x4d, 0x89, 0xe9]
        };
        emit_jump(
            thunks.add(2 * SLOT_SIZE),
            &bottom_info_argument,
            prepend_date_status as *const () as usize,
        );
        emit_jump(
            thunks.add(3 * SLOT_SIZE),
            &[],
            forget_item as *const () as usize,
        );
        emit_jump(
            thunks.add(4 * SLOT_SIZE),
            &[],
            expire_chat_message as *const () as usize,
        );
        emit_jump(
            thunks.add(5 * SLOT_SIZE),
            &[],
            expire_media as *const () as usize,
        );

        emit_jump(
            thunks.add(6 * SLOT_SIZE),
            &[],
            retain_anchored_ephemeral as *const () as usize,
        );
        emit_jump(
            thunks.add(7 * SLOT_SIZE),
            &[],
            apply_content as *const () as usize,
        );

        // Both ephemeral cleanup callers keep EphemeralMessages* in r14.
        emit_jump(
            thunks.add(8 * SLOT_SIZE),
            &[0x4d, 0x89, 0xf0],
            filter_standalone_ephemeral as *const () as usize,
        );

        let original_drop = thunks.add(9 * SLOT_SIZE);
        let original_clear_media = thunks.add(10 * SLOT_SIZE);
        let original_apply_content = thunks.add(11 * SLOT_SIZE);
        for &(rva, bytes, slot) in hooks {
            let trampoline = match slot {
                3 => original_drop,
                5 => original_clear_media,
                7 => original_apply_content,
                _ => continue,
            };
            emit_jump(trampoline, &bytes, base.add(rva + bytes.len()) as usize);
        }

        let mut ignored = 0;
        let process = GetCurrentProcess();
        if VirtualProtect(thunks.cast(), 0x1000, PAGE_EXECUTE_READ, &mut ignored) == 0
            || FlushInstructionCache(process, thunks.cast(), 0x1000) == 0
        {
            VirtualFree(thunks.cast(), 0, MEM_RELEASE);
            return false;
        }

        // Change protection on every site before writing. Restore in reverse
        // order because several calls share a page.
        let mut protections = vec![0; hooks.len()];
        let mut writable = 0;
        for ((rva, bytes, _), old) in hooks.iter().zip(&mut protections) {
            if VirtualProtect(
                base.add(*rva).cast(),
                bytes.len(),
                PAGE_EXECUTE_READWRITE,
                old,
            ) == 0
            {
                break;
            }
            writable += 1;
        }

        let mut installed = false;
        if writable == hooks.len() {
            ACTIVE.set((base as usize, profile)).ok().unwrap();
            ORIGINAL_APPLY_CONTENT.store(original_apply_content as usize, Ordering::Release);
            ORIGINAL_CLEAR_MEDIA.store(original_clear_media as usize, Ordering::Release);
            ORIGINAL_DROP.store(original_drop as usize, Ordering::Release);
            for &(rva, original, slot) in hooks {
                let instruction = base.add(rva);
                let target = thunks.add(slot * SLOT_SIZE);
                let displacement =
                    (target as isize - instruction.add(original.len()) as isize) as i32;
                instruction.write(if matches!(slot, 3 | 5 | 7) {
                    0xe9
                } else {
                    0xe8
                });
                instruction
                    .add(1)
                    .cast::<i32>()
                    .write_unaligned(displacement);
            }

            installed = FlushInstructionCache(process, null(), 0) != 0;
            if !installed {
                for &(rva, bytes, _) in hooks {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(rva), bytes.len());
                }
                FlushInstructionCache(process, null(), 0);
            }
        }

        for ((rva, bytes, _), &old) in hooks[..writable].iter().zip(&protections[..writable]).rev()
        {
            VirtualProtect(base.add(*rva).cast(), bytes.len(), old, &mut ignored);
        }

        if !installed {
            VirtualFree(thunks.cast(), 0, MEM_RELEASE);
        }

        installed
    }
}

// Each thunk leaves the caller's stack layout intact.
unsafe fn emit_jump(slot: *mut u8, prefix: &[u8], destination: usize) {
    let jump = [0xff, 0x25, 0, 0, 0, 0]; // jmp qword ptr [rip]

    unsafe {
        ptr::copy_nonoverlapping(prefix.as_ptr(), slot, prefix.len());
        let slot = slot.add(prefix.len());
        ptr::copy_nonoverlapping(jump.as_ptr(), slot, jump.len());
        slot.add(jump.len())
            .cast::<usize>()
            .write_unaligned(destination);
    }
}

unsafe extern "system" fn filter_deleted_items(event: *mut u8, items: *mut Items) {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();
        let notify: unsafe extern "system" fn(*mut u8, *mut Items) =
            transmute(base + profile.fire_deleted);

        (*items).retain(|item| !retain_message(base, profile, item, false));
        if (*items).begin != (*items).end {
            notify(event, items);
        }
    }
}

unsafe extern "system" fn filter_standalone_ephemeral(
    session: *mut u8,
    items: *mut Items,
    ephemeral: *mut u8,
) {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();
        let unregister: unsafe extern "system" fn(*mut u8, *const u8) =
            transmute(base + profile.unregister_ephemeral);
        let destroy: unsafe extern "system" fn(*mut u8, *mut Items) =
            transmute(base + profile.destroy_batch_with_cache_cleanup);

        // The native callers have finished iterating their ephemeral indexes.
        (*items).retain(|item| {
            let flags = item.add(FLAGS).cast::<u64>().read();
            if flags & (HISTORY_ENTRY | EPHEMERAL) != (HISTORY_ENTRY | EPHEMERAL)
                || flags & (OUTGOING | FAKE_HISTORY_ITEM) != 0
            {
                return true;
            }

            unregister(ephemeral, item);
            mark_retained(base, profile, item, RetainedKind::Message);
            false
        });

        if (*items).begin != (*items).end {
            destroy(session, items);
        }
    }
}

unsafe fn retain_message(
    base: usize,
    profile: &Profile,
    item: *mut u8,
    expiring_media_only: bool,
) -> bool {
    unsafe {
        let flags = item.add(FLAGS).cast::<u64>().read();
        if flags & HISTORY_ENTRY == 0 || flags & EXCLUDED_FLAGS != 0 {
            return false;
        }

        let original: unsafe extern "system" fn(*mut u8) -> *const QString =
            transmute(base + profile.original_text);
        let text = original(item);

        // Service messages return the client's shared empty text.
        if text != item.add(TEXT).cast() {
            return false;
        }

        let media = item.add(MEDIA).cast::<*mut u8>().read();
        let media_ttl = if media.is_null() {
            if (*text).len == 0 {
                return false;
            }
            0
        } else {
            let vtable = media.cast::<usize>().read();
            if vtable != base + profile.media_photo_vtable
                && vtable != base + profile.media_file_vtable
            {
                return false;
            }
            let ttl = media.add(MEDIA_TTL).cast::<i64>().read();
            if !(0..=VIEW_ONCE_TTL).contains(&ttl) {
                return false;
            }
            ttl
        };

        if expiring_media_only && media_ttl == 0 {
            return false;
        }

        if item.add(TTL).cast::<i32>().read() != 0 {
            let apply_ttl: unsafe extern "system" fn(*mut u8, i32) =
                transmute(base + profile.apply_ttl);
            apply_ttl(item, 0);
        }
        // View-once media tracks consumption without a countdown.
        if (1..VIEW_ONCE_TTL).contains(&media_ttl) {
            stop_media_timer(base, profile, item);
        }

        mark_retained(base, profile, item, RetainedKind::Message);

        true
    }
}

unsafe fn mark_retained(base: usize, profile: &Profile, item: *mut u8, kind: RetainedKind) {
    let retained = RETAINED.get_or_init(Mutex::default);
    let previous = retained.lock().unwrap().insert(item as usize, kind);
    if previous.is_none() {
        unsafe {
            let notify: unsafe extern "system" fn(*mut u8, *mut u8) =
                transmute(base + profile.notify_item);
            let history = item.add(ITEM_HISTORY).cast::<*const u8>().read();
            let session = history.add(HISTORY_OWNER).cast::<*mut u8>().read();
            notify(session, item);
        }
    }
}

unsafe extern "system" fn retain_anchored_ephemeral(ephemeral: *mut u8, item: *mut u8) {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();
        let unregister: unsafe extern "system" fn(*mut u8, *const u8) =
            transmute(base + profile.unregister_ephemeral);

        // Drop the old server ID while keeping the backup and private-message state.
        unregister(ephemeral, item);
        mark_retained(base, profile, item, RetainedKind::AnchoredEphemeral);
    }
}

unsafe extern "system" fn apply_content(item: *mut u8, content: *mut c_void) {
    if let Some(retained) = RETAINED.get() {
        let mut retained = retained.lock().unwrap();
        if retained.get(&(item as usize)) == Some(&RetainedKind::AnchoredEphemeral) {
            retained.remove(&(item as usize));
        }
    }

    unsafe {
        let original: unsafe extern "system" fn(*mut u8, *mut c_void) =
            transmute(ORIGINAL_APPLY_CONTENT.load(Ordering::Acquire));
        original(item, content);
    }
}

unsafe extern "system" fn expire_chat_message(session: *mut u8, item: *mut u8) {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();
        if !retain_message(base, profile, item, false) {
            let destroy: unsafe extern "system" fn(*mut u8, *mut u8) =
                transmute(base + profile.destroy_with_cache_cleanup);
            destroy(session, item);
        }
    }
}

unsafe extern "system" fn expire_media(item: *mut u8) {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();
        if retain_message(base, profile, item, true) {
            return;
        }

        let clear: unsafe extern "system" fn(*mut u8) =
            transmute(ORIGINAL_CLEAR_MEDIA.load(Ordering::Acquire));
        clear(item);
    }
}

unsafe fn stop_media_timer(base: usize, profile: &Profile, item: *mut u8) {
    unsafe {
        let unarm: unsafe extern "system" fn(*mut u8) =
            transmute(base + profile.unarm_media_destroy);
        unarm(item);

        // Mirror the client's RuntimeComposer lookup for HistoryServiceSelfDestruct.
        let index: unsafe extern "system" fn() -> i32 =
            transmute(base + profile.self_destruct_index);
        let components = item.cast::<*mut u8>().read();
        let metadata = components.cast::<*const u8>().read();
        let offset = metadata
            .add(0x18 + index() as usize * 8)
            .cast::<i32>()
            .read();
        if offset >= 8 {
            let destruct_at = components.add(offset as usize + 0xc);
            if destruct_at.add(4).read() == 0 {
                destruct_at.cast::<i32>().write(0);
            }
        }
    }
}

unsafe extern "system" fn forget_item(item: *mut u8) {
    if let Some(retained) = RETAINED.get() {
        retained.lock().unwrap().remove(&(item as usize));
    }

    unsafe {
        let original: unsafe extern "system" fn(*mut u8) =
            transmute(ORIGINAL_DROP.load(Ordering::Acquire));
        original(item);
    }
}

unsafe extern "system" fn bottom_info_data(output: *mut u8, message: *mut u8) -> *mut u8 {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();
        let original: unsafe extern "system" fn(*mut u8, *mut u8) -> *mut u8 =
            transmute(base + profile.bottom_info);
        let result = original(output, message);

        if is_retained_message(message) {
            *result.add(BOTTOM_INFO_DATA_FLAGS).cast::<u16>() |= DELETED;
        }

        result
    }
}

unsafe fn is_retained_message(message: *const u8) -> bool {
    RETAINED.get().is_some_and(|retained| {
        let item = unsafe { message.add(ELEMENT_ITEM).cast::<usize>().read() };
        retained.lock().unwrap().contains_key(&item)
    })
}

unsafe extern "system" fn prepend_date_status(
    output: *mut QString,
    author_separator: *const QString,
    date: *mut QString,
    bottom_info: *const u8,
) -> *mut QString {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();

        let deleted = if let Some(offset) = profile.bottom_info_member {
            is_retained_message(bottom_info.sub(offset))
        } else {
            bottom_info.add(BOTTOM_INFO_FLAGS).cast::<u16>().read() & DELETED != 0
        };
        if deleted {
            let from_utf16: unsafe extern "system" fn(
                *mut QString,
                *const u16,
                isize,
            ) -> *mut QString = transmute(base + profile.string_from_utf16);
            let append: unsafe extern "system" fn(*mut QString, *const QString) -> *mut QString =
                transmute(base + profile.append_string);
            let drop_string: unsafe extern "system" fn(*mut QString) =
                transmute(base + profile.drop_string);

            // Prefix the already formatted date before the client measures the author and date.
            let status = b"deleted ".map(u16::from);
            let mut full_date = MaybeUninit::<QString>::uninit();
            from_utf16(
                full_date.as_mut_ptr(),
                status.as_ptr(),
                status.len() as isize,
            );
            append(full_date.as_mut_ptr(), date);
            let mut previous = date.replace(full_date.assume_init());
            drop_string(&mut previous);
        }

        let join: unsafe extern "system" fn(
            *mut QString,
            *const QString,
            *const QString,
        ) -> *mut QString = transmute(base + profile.join_strings);
        join(output, author_separator, date)
    }
}

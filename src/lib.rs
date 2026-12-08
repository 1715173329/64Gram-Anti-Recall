#![cfg(all(windows, target_arch = "x86_64"))]

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::transmute;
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

// Bit 15 is unused in this build's BottomInfo::Data::Flag.
const DELETED: u16 = 0x8000;

const SESSION_DELETE_EVENT_FIELD: usize = 0x258;

const FLAGS: usize = 0x28;
const MEDIA: usize = 0x60;
const MEDIA_TTL: usize = 0x20;
const TEXT: usize = 0x30;
const TTL: usize = 0xdc;

const EPHEMERAL: u64 = 1 << 63;
const FAKE_HISTORY_ITEM: u64 = 1 << 31;
const HISTORY_ENTRY: u64 = 1 << 29;
const LOCAL: u64 = 1 << 30;
const OUTGOING: u64 = 1 << 11;

const EXCLUDED_FLAGS: u64 = OUTGOING | LOCAL | FAKE_HISTORY_ITEM | EPHEMERAL;

static ACTIVE: OnceLock<(usize, &Profile)> = OnceLock::new();
static ORIGINAL_DROP: AtomicUsize = AtomicUsize::new(0);
static RETAINED: OnceLock<Mutex<HashSet<usize>>> = OnceLock::new();

#[repr(C)]
struct Items {
    begin: *mut *mut u8,
    end: *mut *mut u8,
    _capacity: *mut *mut u8,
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

        // In layoutDateText r13 is BottomInfo*. Forward it as the third argument.
        emit_jump(
            thunks.add(2 * SLOT_SIZE),
            &[0x4d, 0x89, 0xe8],
            append_date_status as *const () as usize,
        );
        emit_jump(
            thunks.add(3 * SLOT_SIZE),
            &[],
            forget_item as *const () as usize,
        );
        let original_drop = thunks.add(4 * SLOT_SIZE);
        let (_, prologue, _) = hooks[6];
        emit_jump(
            original_drop,
            &prologue,
            base.add(profile.drop_item + prologue.len()) as usize,
        );

        let mut ignored = 0;
        let process = GetCurrentProcess();
        if VirtualProtect(thunks.cast(), 0x1000, PAGE_EXECUTE_READ, &mut ignored) == 0
            || FlushInstructionCache(process, thunks.cast(), 0x1000) == 0
        {
            VirtualFree(thunks.cast(), 0, MEM_RELEASE);
            return false;
        }

        // Change protection on every site before writing. Restore in reverse
        // order because the two deletion calls share a page.
        let mut protections = [0; 7];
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
            ORIGINAL_DROP.store(original_drop as usize, Ordering::Release);
            for (rva, original, slot) in hooks {
                let instruction = base.add(rva);
                let target = thunks.add(slot * SLOT_SIZE);
                let displacement =
                    (target as isize - instruction.add(original.len()) as isize) as i32;
                instruction.write(if rva == profile.drop_item { 0xe9 } else { 0xe8 });
                instruction
                    .add(1)
                    .cast::<i32>()
                    .write_unaligned(displacement);
            }

            installed = FlushInstructionCache(process, null(), 0) != 0;
            if !installed {
                for (rva, bytes, _) in hooks {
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

        let session = event.sub(SESSION_DELETE_EVENT_FIELD);
        let mut read = (*items).begin;
        let mut write = read;

        while read != (*items).end {
            let item = read.read();
            if !retain_message(base, profile, session, item) {
                if write != read {
                    write.write(item);
                }
                write = write.add(1);
            }

            read = read.add(1);
        }

        (*items).end = write;
        if (*items).begin != write {
            notify(event, items);
        }
    }
}

unsafe fn retain_message(base: usize, profile: &Profile, session: *mut u8, item: *mut u8) -> bool {
    unsafe {
        let flags = item.add(FLAGS).cast::<u64>().read();
        if flags & HISTORY_ENTRY == 0
            || flags & EXCLUDED_FLAGS != 0
            || item.add(TTL).cast::<u32>().read() != 0
        {
            return false;
        }

        let original: unsafe extern "system" fn(*mut u8) -> *const QString =
            transmute(base + profile.original_text);
        let text = original(item);

        // Service messages return the client's shared empty text.
        if text != item.add(TEXT).cast() {
            return false;
        }

        let media = item.add(MEDIA).cast::<*const u8>().read();
        if media.is_null() {
            if (*text).len == 0 {
                return false;
            }
        } else {
            let vtable = media.cast::<usize>().read();
            if (vtable != base + profile.media_photo_vtable
                && vtable != base + profile.media_file_vtable)
                || media.add(MEDIA_TTL).cast::<i64>().read() != 0
            {
                return false;
            }
        }

        let retained = RETAINED.get_or_init(Mutex::default);
        let newly_retained = retained.lock().unwrap().insert(item as usize);
        if newly_retained {
            let notify: unsafe extern "system" fn(*mut u8, *mut u8) =
                transmute(base + profile.notify_item);
            notify(session, item);
        }

        true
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

        if let Some(retained) = RETAINED.get() {
            let item = message.add(ELEMENT_ITEM).cast::<usize>().read();
            if retained.lock().unwrap().contains(&item) {
                *result.add(BOTTOM_INFO_DATA_FLAGS).cast::<u16>() |= DELETED;
            }
        }

        result
    }
}

unsafe extern "system" fn append_date_status(
    text: *mut QString,
    date: *const QString,
    bottom_info: *const u8,
) -> *mut QString {
    unsafe {
        let &(base, profile) = ACTIVE.get().unwrap();
        let append: unsafe extern "system" fn(*mut QString, *const QString) -> *mut QString =
            transmute(base + profile.append_string);
        let result = append(text, date);

        if bottom_info.add(BOTTOM_INFO_FLAGS).cast::<u16>().read() & DELETED != 0 {
            let append_utf16: unsafe extern "system" fn(
                *mut QString,
                *const u16,
                isize,
            ) -> *mut QString = transmute(base + profile.append_utf16);
            let status = b" deleted".map(u16::from);
            append_utf16(result, status.as_ptr(), status.len() as isize);
        }

        result
    }
}

#![windows_subsystem = "windows"]

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::mem::{size_of, transmute};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, CREATE_PROCESS_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT,
    DebugActiveProcessStop, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, FlushInstructionCache,
    GetThreadContext, LOAD_DLL_DEBUG_EVENT, ReadProcessMemory, SetThreadContext, WaitForDebugEvent,
    WriteProcessMemory,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW, GetProcAddress,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualAllocEx,
    VirtualFreeEx, VirtualProtectEx,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, DEBUG_ONLY_THIS_PROCESS, GetExitCodeThread, OpenThread, ResumeThread,
    SuspendThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_ICONWARNING, MessageBoxW};

mod profiles;

use profiles::PROFILES;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

fn main() {
    if let Err(error) = launch() {
        dialog(
            &format!("Could not start 64Gram.exe from the launcher directory.\n\n{error}"),
            MB_ICONERROR,
        );
        std::process::exit(1);
    }
}

fn launch() -> io::Result<()> {
    let launcher = std::env::current_exe()?;
    let folder = launcher
        .parent()
        .ok_or_else(|| io::Error::other("Could not find the launcher directory."))?;

    let client = folder.join("64Gram.exe");
    let dll = folder.join("anti_revoke.dll");
    let command = || {
        let mut command = Command::new(&client);
        command
            .current_dir(folder)
            .args(std::env::args_os().skip(1));
        command
    };

    let attempt = (|| {
        let (locked_client, entry_rva, entry_byte) = checked_client(&client)?;
        if !dll.is_file() {
            return Err(io::Error::other(
                "Could not find anti_revoke.dll next to the launcher.",
            ));
        }

        // Windows automatically enables heap debugging at process startup
        // under a debugger. Detaching before main does not undo that setup.
        let mut child = command()
            .env("_NO_DEBUG_HEAP", "1")
            .creation_flags(DEBUG_ONLY_THIS_PROCESS)
            .spawn()?;
        drop(locked_client);

        let result = (|| {
            let main = pause_at_entry(&child, entry_rva, entry_byte)?;
            load_plugin(&child, &dll)?;

            if unsafe { ResumeThread(main.as_raw_handle()) } != 1 {
                return Err(win_error("ResumeThread"));
            }
            Ok(())
        })();

        if result.is_err() {
            // Discard only the process owned by this launch attempt. It may
            // still have an entry breakpoint or an in-flight DLL loader.
            let _ = child.kill();
            unsafe {
                DebugActiveProcessStop(child.id());
                WaitForSingleObject(child.as_raw_handle(), 1000);
            }
        }

        result
    })();

    if let Err(error) = attempt {
        command().spawn()?;
        dialog(
            &format!("64Gram was started without Anti-Revoke.\n\n{error}"),
            MB_ICONWARNING,
        );
    }

    Ok(())
}

fn checked_client(path: &Path) -> io::Result<(File, usize, u8)> {
    // Prevent ordinary updates from replacing the executable between hashing and spawn.
    const FILE_SHARE_READ: u32 = 1;

    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;

    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    let hash = format!("{:x}", hash.finalize());
    let profile = PROFILES
        .iter()
        .find(|profile| profile.sha256 == hash)
        .ok_or_else(|| {
            io::Error::other("This 64Gram build does not have a verified Anti-Revoke profile.")
        })?;

    // The hash identifies the whole file. Read the PE entry from that same handle.
    let mut word = [0u8; 4];
    file.seek(SeekFrom::Start(0x3c))?;
    file.read_exact(&mut word)?;
    let pe = u64::from(u32::from_le_bytes(word));

    file.seek(SeekFrom::Start(pe + 24 + 16))?;
    file.read_exact(&mut word)?;
    let entry_rva = u32::from_le_bytes(word) as usize;

    if entry_rva == 0 || entry_rva >= profile.image_size {
        return Err(io::Error::other("Invalid 64Gram PE entry point."));
    }

    Ok((file, entry_rva, profile.entry_byte))
}

// Windows x64 requires a 16-byte-aligned CONTEXT.
#[repr(align(16))]
struct AlignedContext(CONTEXT);

fn pause_at_entry(child: &Child, entry_rva: usize, original_byte: u8) -> io::Result<OwnedHandle> {
    let process = child.as_raw_handle();
    let mut main = None;
    let mut entry = null_mut();
    let mut initial_breakpoint = true;
    let deadline = Instant::now() + STARTUP_TIMEOUT;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Timed out waiting for the 64Gram entry point.",
            ));
        }

        let mut event = DEBUG_EVENT::default();
        if unsafe { WaitForDebugEvent(&mut event, remaining.as_millis().max(1) as u32) } == 0 {
            return Err(win_error("WaitForDebugEvent"));
        }

        let mut status = DBG_CONTINUE;
        let mut paused = false;

        match event.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let info = unsafe { event.u.CreateProcessInfo };
                if !info.hFile.is_null() {
                    unsafe { CloseHandle(info.hFile) };
                }

                let thread = owned(
                    unsafe {
                        OpenThread(
                            THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                            0,
                            event.dwThreadId,
                        )
                    },
                    "OpenThread",
                )?;

                entry = info.lpBaseOfImage.wrapping_byte_add(entry_rva);
                let mut original = 0u8;
                let mut read = 0;
                if unsafe {
                    ReadProcessMemory(
                        process,
                        entry,
                        (&mut original as *mut u8).cast(),
                        1,
                        &mut read,
                    )
                } == 0
                    || read != 1
                    || original != original_byte
                {
                    return Err(io::Error::other("The 64Gram entry point did not match."));
                }

                entry_byte(process, entry, 0xcc)?;
                main = Some((thread, event.dwThreadId));
            }
            LOAD_DLL_DEBUG_EVENT => {
                let file = unsafe { event.u.LoadDll.hFile };
                if !file.is_null() {
                    unsafe { CloseHandle(file) };
                }
            }
            EXCEPTION_DEBUG_EVENT => {
                let exception = unsafe { event.u.Exception.ExceptionRecord };
                if exception.ExceptionCode == EXCEPTION_BREAKPOINT {
                    if let Some((thread, thread_id)) = &main
                        && event.dwThreadId == *thread_id
                        && exception.ExceptionAddress == entry
                    {
                        entry_byte(process, entry, original_byte)?;

                        let thread = thread.as_raw_handle();
                        let mut context = AlignedContext(CONTEXT {
                            ContextFlags: CONTEXT_CONTROL_AMD64,
                            ..Default::default()
                        });
                        if unsafe { GetThreadContext(thread, &mut context.0) } == 0 {
                            return Err(win_error("GetThreadContext"));
                        }

                        context.0.Rip = entry as u64;
                        if unsafe { SetThreadContext(thread, &context.0) } == 0 {
                            return Err(win_error("SetThreadContext"));
                        }

                        if unsafe { SuspendThread(thread) } == u32::MAX {
                            return Err(win_error("SuspendThread"));
                        }
                        paused = true;
                    } else if initial_breakpoint {
                        initial_breakpoint = false;
                    } else {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else {
                    status = DBG_EXCEPTION_NOT_HANDLED;
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status) };
                return Err(io::Error::other(
                    "64Gram exited before the plugin could load.",
                ));
            }
            _ => {}
        }

        if unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status) } == 0 {
            return Err(win_error("ContinueDebugEvent"));
        }

        if paused {
            if unsafe { DebugActiveProcessStop(child.id()) } == 0 {
                return Err(win_error("DebugActiveProcessStop"));
            }

            return Ok(main
                .expect("entry breakpoint requires the primary thread")
                .0);
        }
    }
}

fn remote_loader(pid: u32) -> io::Result<usize> {
    // The export can be implemented by a different system DLL. Resolve its
    // actual owner, then use the same module's relocated address in the child.
    let kernel32 = wide(OsStr::new("kernel32.dll"));
    let kernel32 = unsafe { GetModuleHandleW(kernel32.as_ptr()) };
    if kernel32.is_null() {
        return Err(win_error("GetModuleHandleW"));
    }

    let load_library = unsafe { GetProcAddress(kernel32, c"LoadLibraryW".as_ptr().cast()) };
    let address = load_library.ok_or_else(|| win_error("GetProcAddress"))? as usize;
    let mut module = null_mut();
    let flags =
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    if unsafe { GetModuleHandleExW(flags, address as *const u16, &mut module) } == 0 {
        return Err(win_error("GetModuleHandleExW"));
    }

    let mut path = [0u16; 1024];
    let length =
        unsafe { GetModuleFileNameW(module, path.as_mut_ptr(), path.len() as u32) } as usize;
    if length == 0 || length == path.len() {
        return Err(win_error("GetModuleFileNameW"));
    }
    let path = OsString::from_wide(&path[..length]);
    let name = Path::new(&path)
        .file_name()
        .unwrap_or(&path)
        .to_string_lossy();
    let offset = address - module as usize;

    let snapshot = owned(
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid) },
        "CreateToolhelp32Snapshot",
    )?;
    let mut entry = MODULEENTRY32W {
        dwSize: size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };

    let mut found = unsafe { Module32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while found != 0 {
        let module = String::from_utf16_lossy(&entry.szModule);
        if module.trim_end_matches('\0').eq_ignore_ascii_case(&name)
            && offset < entry.modBaseSize as usize
        {
            return Ok(entry.modBaseAddr as usize + offset);
        }
        found = unsafe { Module32NextW(snapshot.as_raw_handle(), &mut entry) };
    }

    Err(io::Error::other(
        "Could not find the system DLL that provides LoadLibraryW in 64Gram.",
    ))
}

fn load_plugin(child: &Child, dll: &Path) -> io::Result<()> {
    let address = remote_loader(child.id())?;
    let process = child.as_raw_handle();
    let path = wide(dll.as_os_str());
    let bytes = unsafe { std::slice::from_raw_parts(path.as_ptr().cast(), size_of_val(&path[..])) };

    let remote = unsafe {
        VirtualAllocEx(
            process,
            null(),
            bytes.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return Err(win_error("VirtualAllocEx"));
    }

    // On a failure the caller terminates this child, releasing its allocation.
    write_remote(process, remote, bytes)?;
    let start: unsafe extern "system" fn(*mut c_void) -> u32 = unsafe { transmute(address) };
    let loader = owned(
        unsafe { CreateRemoteThread(process, null(), 0, Some(start), remote, 0, null_mut()) },
        "CreateRemoteThread",
    )?;

    match unsafe { WaitForSingleObject(loader.as_raw_handle(), STARTUP_TIMEOUT.as_millis() as u32) }
    {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Timed out loading the plugin.",
            ));
        }
        _ => return Err(win_error("WaitForSingleObject")),
    }

    let mut result = 0;
    if unsafe { GetExitCodeThread(loader.as_raw_handle(), &mut result) } == 0 {
        return Err(win_error("GetExitCodeThread"));
    }
    if result == 0 {
        return Err(io::Error::other(
            "The plugin failed to load or rejected this 64Gram build.",
        ));
    }

    if unsafe { VirtualFreeEx(process, remote, 0, MEM_RELEASE) } == 0 {
        return Err(win_error("VirtualFreeEx"));
    }

    Ok(())
}

fn entry_byte(process: HANDLE, address: *mut c_void, byte: u8) -> io::Result<()> {
    let mut previous = 0;
    if unsafe { VirtualProtectEx(process, address, 1, PAGE_EXECUTE_READWRITE, &mut previous) } == 0
    {
        return Err(win_error("VirtualProtectEx"));
    }

    let written = write_remote(process, address, &[byte]);
    let mut ignored = 0;
    let restored = unsafe { VirtualProtectEx(process, address, 1, previous, &mut ignored) };
    written?;
    if restored == 0 {
        return Err(win_error("VirtualProtectEx"));
    }

    if unsafe { FlushInstructionCache(process, address, 1) } == 0 {
        return Err(win_error("FlushInstructionCache"));
    }

    Ok(())
}

fn write_remote(process: HANDLE, address: *mut c_void, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    if unsafe {
        WriteProcessMemory(
            process,
            address,
            bytes.as_ptr().cast(),
            bytes.len(),
            &mut written,
        )
    } == 0
        || written != bytes.len()
    {
        return Err(win_error("WriteProcessMemory"));
    }

    Ok(())
}

fn dialog(message: &str, icon: u32) {
    let message = wide(OsStr::new(message));
    let title = wide(OsStr::new("Telegram Anti-Revoke"));

    unsafe { MessageBoxW(null_mut(), message.as_ptr(), title.as_ptr(), icon) };
}

fn owned(handle: HANDLE, operation: &str) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(win_error(operation))
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn win_error(operation: &str) -> io::Error {
    io::Error::other(format!("{operation} ({})", io::Error::last_os_error()))
}

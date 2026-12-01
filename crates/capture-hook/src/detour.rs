use iced_x86::{BlockEncoder, BlockEncoderOptions, Decoder, DecoderOptions, InstructionBlock};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::Mutex;
use windows::Win32::Foundation::GetLastError;
use windows::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualAlloc, VirtualProtect, VirtualQuery,
};
use windows::Win32::System::Threading::GetCurrentProcess;

static PATCHED_TARGETS: Lazy<Mutex<HashMap<usize, usize>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static VTABLE_ORIGINALS: Lazy<Mutex<HashMap<(usize, usize), usize>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

unsafe fn allocate_near(target: usize, size: usize) -> Option<*mut u8> {
    unsafe {
        let min_addr = target.saturating_sub(0x3800_0000).max(0x10000);
        let max_addr = target.saturating_add(0x3800_0000);
        let mut cursor = min_addr;
        while cursor < max_addr {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let got = VirtualQuery(
                Some(cursor as *const _),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if got == 0 {
                break;
            }
            if mbi.State == MEM_FREE && mbi.RegionSize >= 0x10000 {
                let aligned = (mbi.BaseAddress as usize + 0xFFFF) & !0xFFFFusize;
                if aligned >= min_addr && aligned + size <= max_addr {
                    let ptr = VirtualAlloc(
                        Some(aligned as *const _),
                        size,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_EXECUTE_READWRITE,
                    );
                    if !ptr.is_null() {
                        return Some(ptr.cast());
                    }
                }
            }
            cursor = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize.max(0x10000));
        }
        // Fallback anywhere if low/high range fragmented
        let ptr = VirtualAlloc(None, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        (!ptr.is_null()).then_some(ptr.cast())
    }
}

fn write_abs_jump_14(dst: *mut u8, target: usize) {
    unsafe {
        // jmp qword ptr [rip + 0]; dq target
        let mut bytes = [0xFFu8, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        bytes[6..14].copy_from_slice(&(target as u64).to_le_bytes());
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, 14);
    }
}

/// Installs an instruction-boundary-safe x64 inline trampoline hook and returns the
/// relocated trampoline address to call the original function.
pub unsafe fn hook_function(target: usize, detour: usize) -> std::result::Result<usize, String> {
    if target == 0 || detour == 0 {
        return Err("zero hook target or detour".into());
    }
    let mut map = PATCHED_TARGETS.lock().unwrap();
    if let Some(&tramp) = map.get(&target) {
        return Ok(tramp);
    }

    unsafe {
        // Follow trivial stub indirections? Only read target bytes and relocate cleanly.
        let prologue = std::slice::from_raw_parts(target as *const u8, 64);
        let mut decoder = Decoder::with_ip(64, prologue, target as u64, DecoderOptions::NONE);
        let mut stolen = Vec::new();
        let mut stolen_len = 0usize;
        for insn in &mut decoder {
            stolen_len += insn.len();
            stolen.push(insn);
            if stolen_len >= 14 {
                break;
            }
        }
        if stolen_len < 14 {
            return Err("insufficient instructions in prologue for 14-byte jump".into());
        }

        let tramp_ptr = allocate_near(target, 4096).ok_or_else(|| {
            format!(
                "VirtualAlloc near {target:#x} failed ({:?})",
                GetLastError()
            )
        })?;

        let block = InstructionBlock::new(&stolen, tramp_ptr as u64);
        let encoded = BlockEncoder::encode(64, block, BlockEncoderOptions::NONE)
            .map_err(|e| format!("iced-x86 BlockEncoder failed for {target:#x}: {e}"))?;
        let code = &encoded.code_buffer;
        if code.len() + 16 > 4096 {
            return Err("encoded trampoline exceeded page".into());
        }
        std::ptr::copy_nonoverlapping(code.as_ptr(), tramp_ptr, code.len());
        write_abs_jump_14(tramp_ptr.add(code.len()), target + stolen_len);
        let _ = FlushInstructionCache(GetCurrentProcess(), Some(tramp_ptr.cast()), code.len() + 14);

        let mut old_prot = PAGE_PROTECTION_FLAGS(0);
        VirtualProtect(
            target as *const _,
            stolen_len,
            PAGE_EXECUTE_READWRITE,
            &mut old_prot,
        )
        .map_err(|e| format!("VirtualProtect(hook target {target:#x}) failed: {e}"))?;

        write_abs_jump_14(target as *mut u8, detour);
        for off in 14..stolen_len {
            *((target + off) as *mut u8) = 0x90;
        }
        let mut ignored = PAGE_PROTECTION_FLAGS(0);
        let _ = VirtualProtect(target as *const _, stolen_len, old_prot, &mut ignored);
        let _ = FlushInstructionCache(GetCurrentProcess(), Some(target as *const _), stolen_len);

        let tramp_addr = tramp_ptr as usize;
        map.insert(target, tramp_addr);
        Ok(tramp_addr)
    }
}

/// Atomically patches a COM interface vtable slot and remembers the original function pointer.
pub unsafe fn patch_vtable_slot(
    com_obj: *mut core::ffi::c_void,
    slot_index: usize,
    detour: usize,
) -> Option<usize> {
    if com_obj.is_null() {
        return None;
    }
    unsafe {
        let vtbl = *(com_obj as *const *mut usize);
        if vtbl.is_null() {
            return None;
        }
        let key = (vtbl as usize, slot_index);
        let mut map = VTABLE_ORIGINALS.lock().unwrap();
        if let Some(&orig) = map.get(&key) {
            return Some(orig);
        }
        let slot_ptr = vtbl.add(slot_index);
        let orig = *slot_ptr;
        if orig == 0 || orig == detour {
            return Some(orig);
        }
        let mut old_prot = PAGE_PROTECTION_FLAGS(0);
        if VirtualProtect(
            slot_ptr.cast(),
            size_of::<usize>(),
            PAGE_READWRITE,
            &mut old_prot,
        )
        .is_err()
        {
            return None;
        }
        std::ptr::write_volatile(slot_ptr, detour);
        let mut ignored = PAGE_PROTECTION_FLAGS(0);
        let _ = VirtualProtect(slot_ptr.cast(), size_of::<usize>(), old_prot, &mut ignored);
        map.insert(key, orig);
        Some(orig)
    }
}

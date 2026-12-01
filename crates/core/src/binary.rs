use crate::{Result, invalid};
use iced_x86::{Decoder, DecoderOptions, FlowControl};
use object::LittleEndian as LE;
use object::read::pe::{ImageNtHeaders, Import, PeFile, PeFile32, PeFile64};
use object::{Object, ObjectSection, ObjectSymbol};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_FUNCTIONS: usize = 1_250_000;
const MAX_REFERENCES: usize = 200_000;
const MAX_TEXT: usize = 512;

#[derive(Debug, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub address: u64,
    pub virtual_size: u64,
    pub file_offset: Option<u64>,
    pub file_size: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ImportEntry {
    pub library: String,
    pub symbol: String,
    pub iat_rva: Option<u32>,
    pub graphics_family: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NamedAddress {
    pub name: String,
    pub address: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Function {
    pub start_rva: u32,
    pub end_rva: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ImportReference {
    pub instruction_rva: u32,
    pub function_rva: u32,
    pub iat_rva: u32,
    pub kind: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CallReference {
    pub instruction_rva: u32,
    pub caller_rva: u32,
    pub target_rva: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ShaderContainer {
    pub format: String,
    pub file_offset: u64,
    pub size: u32,
    pub sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ShaderReference {
    pub function_rva: u32,
    pub instruction_rva: u32,
    pub shader_index: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BinaryReport {
    pub file_bytes: u64,
    pub sha256: String,
    pub format: String,
    pub architecture: String,
    pub image_base: u64,
    pub entry: u64,
    pub sections: Vec<Section>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<NamedAddress>,
    pub symbols: Vec<NamedAddress>,
    pub unwind_functions: usize,
    pub decoded_functions: usize,
    pub decoded_function_bytes: u64,
    pub unwind_function_sample: Vec<Function>,
    pub graphics_import_references: Vec<ImportReference>,
    pub direct_calls_to_graphics_functions: Vec<CallReference>,
    pub shader_containers: Vec<ShaderContainer>,
    pub shader_references: Vec<ShaderReference>,
    pub notices: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct StaticOptions {
    /// Aggregate bytes presented to the bounded x64 linear decoder.
    pub max_code_bytes: usize,
    /// Number of unwind functions retained for display.
    pub function_sample: usize,
    pub caller_depth: usize,
}

impl Default for StaticOptions {
    fn default() -> Self {
        Self {
            max_code_bytes: 128 * 1024 * 1024,
            function_sample: 256,
            caller_depth: 1,
        }
    }
}

pub fn analyze(path: &Path, options: StaticOptions) -> Result<BinaryReport> {
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Allow other readers and deny writes and deletes while the file view is alive.
        open.share_mode(1);
    }
    let file = open.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_BINARY_BYTES || metadata.len() == 0 {
        return Err(invalid(
            "binary must be a nonempty regular file within 512 MiB",
        ));
    }
    #[cfg(windows)]
    let bytes = unsafe { memmap2::MmapOptions::new().map(&file)? };
    // A copy avoids file-backed mapping races on systems without Windows share modes.
    #[cfg(not(windows))]
    let bytes = {
        use std::io::Read;
        let mut bytes = Vec::new();
        file.take(MAX_BINARY_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BINARY_BYTES {
            return Err(invalid("binary grew past the file budget"));
        }
        bytes
    };
    analyze_bytes(&bytes, options)
}

pub fn analyze_bytes(data: &[u8], options: StaticOptions) -> Result<BinaryReport> {
    if data.len() as u64 > MAX_BINARY_BYTES {
        return Err(invalid("binary exceeds 512 MiB"));
    }
    let file = object::File::parse(data)?;
    let mut report = BinaryReport {
        file_bytes: data.len() as u64,
        sha256: format!("{:x}", Sha256::digest(data)),
        format: format!("{:?}", file.format()),
        architecture: format!("{:?}", file.architecture()),
        image_base: file.relative_address_base(),
        entry: file.entry(),
        sections: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        symbols: Vec::new(),
        unwind_functions: 0,
        decoded_functions: 0,
        decoded_function_bytes: 0,
        unwind_function_sample: Vec::new(),
        graphics_import_references: Vec::new(),
        direct_calls_to_graphics_functions: Vec::new(),
        shader_containers: shader_containers(data),
        shader_references: Vec::new(),
        notices: Vec::new(),
    };
    for section in file.sections().take(4096) {
        let (file_offset, file_size) = section.file_range().unzip();
        report.sections.push(Section {
            name: section
                .name()
                .unwrap_or("<invalid name>")
                .chars()
                .take(MAX_TEXT)
                .collect(),
            address: section.address(),
            virtual_size: section.size(),
            file_offset,
            file_size,
        });
    }
    report.exports = file
        .exports()?
        .into_iter()
        .take(8192)
        .map(|export| NamedAddress {
            name: display(export.name()),
            address: export.address(),
        })
        .collect();
    for symbol in file
        .symbols()
        .filter(|symbol| symbol.is_definition())
        .take(8192)
    {
        if let Ok(name) = symbol.name_bytes() {
            report.symbols.push(NamedAddress {
                name: display(name),
                address: symbol.address(),
            });
        }
    }
    if data.starts_with(b"MZ") {
        if file.is_64() {
            let pe = PeFile64::parse(data)?;
            report.imports = pe_imports(&pe, 8)?;
            if file.architecture() == object::Architecture::X86_64 {
                scan_pe64(&pe, options, &mut report)?;
            }
        } else {
            report.imports = pe_imports(&PeFile32::parse(data)?, 4)?;
        }
    } else {
        for import in file.imports()?.into_iter().take(32768) {
            let label = display(import.library());
            report.imports.push(ImportEntry {
                graphics_family: graphics_family(&label).map(str::to_owned),
                library: label,
                symbol: display(import.name()),
                iat_rva: None,
            });
        }
    }
    report.notices.push("Imports and container offsets are static evidence. Callers are candidate graphics-related functions. Runtime behavior was not observed.".into());
    Ok(report)
}

fn display(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TEXT)]).into_owned()
}

fn graphics_family(library: &str) -> Option<&'static str> {
    let name = library.to_ascii_lowercase();
    if name.starts_with("d3d12") || name == "d3d11.dll" || name == "d3dcompiler_47.dll" {
        Some("Direct3D")
    } else if name.starts_with("dxgi") {
        Some("DXGI")
    } else if name.starts_with("vulkan") || name.starts_with("libvulkan") {
        Some("Vulkan")
    } else if name.starts_with("xboxbvhbuilder") {
        Some("Xbox BVH")
    } else if name.starts_with("amd_fidelityfx") || name.starts_with("nvngx_dlss") {
        Some("Upscaling")
    } else if name == "opengl32.dll" || name.starts_with("libgl.so") {
        Some("OpenGL")
    } else {
        None
    }
}

fn pe_imports<'data, P: ImageNtHeaders>(
    pe: &PeFile<'data, P>,
    width: u32,
) -> Result<Vec<ImportEntry>> {
    let mut imports = Vec::new();
    if let Some(table) = pe.import_table()? {
        for descriptor in table.descriptors()? {
            let descriptor = descriptor?;
            let label = display(table.name(descriptor.name.get(LE))?);
            let family = graphics_family(&label);
            let lookup = descriptor.original_first_thunk.get(LE);
            let iat = descriptor.first_thunk.get(LE);
            let mut list = table.thunks(if lookup == 0 { iat } else { lookup })?;
            let mut address = iat;
            while let Some(thunk) = list.next::<P>()? {
                if imports.len() >= 32768 {
                    return Err(invalid("PE import entry budget exceeded"));
                }
                let symbol = match table.import::<P>(thunk)? {
                    Import::Name(_, name) => display(name),
                    Import::Ordinal(number) => format!("#{number}"),
                };
                imports.push(ImportEntry {
                    library: label.clone(),
                    symbol,
                    graphics_family: family.map(str::to_owned),
                    iat_rva: Some(address),
                });
                address = address
                    .checked_add(width)
                    .ok_or_else(|| invalid("import table RVA overflow"))?;
            }
        }
    }
    Ok(imports)
}

fn scan_pe64(pe: &PeFile64<'_>, options: StaticOptions, report: &mut BinaryReport) -> Result<()> {
    let Some(directory) = pe.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else {
        report
            .notices
            .push("No x64 exception directory. Function scanning skipped.".into());
        return Ok(());
    };
    let section_table = pe.section_table();
    let unwind = directory.data(pe.data(), &section_table)?;
    if !unwind.len().is_multiple_of(12) {
        return Err(invalid("malformed x64 exception table"));
    }
    if unwind.len() / 12 > MAX_FUNCTIONS {
        return Err(invalid("x64 exception table exceeds function budget"));
    }
    let graphics: BTreeMap<_, _> = report
        .imports
        .iter()
        .filter_map(|entry| Some((entry.iat_rva?, entry.graphics_family.as_deref()?)))
        .collect();
    let mut regions = Vec::new();
    let mut consumed = 0usize;
    for entry in unwind.as_chunks::<12>().0 {
        let start = u32::from_le_bytes(entry[0..4].try_into().unwrap());
        let end = u32::from_le_bytes(entry[4..8].try_into().unwrap());
        if start >= end {
            continue;
        }
        let Some(section) = section_table.section_containing(start) else {
            continue;
        };
        if section.characteristics.get(LE) & object::pe::IMAGE_SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let Some(code) = section
            .pe_data_at(pe.data(), start)
            .and_then(|bytes| bytes.get(..(end - start) as usize))
        else {
            continue;
        };
        report.unwind_functions += 1;
        if report.unwind_function_sample.len() < options.function_sample.min(MAX_FUNCTIONS) {
            report.unwind_function_sample.push(Function {
                start_rva: start,
                end_rva: end,
            });
        }
        if consumed.saturating_add(code.len()) <= options.max_code_bytes.min(256 * 1024 * 1024) {
            consumed += code.len();
            regions.push((start, code));
        }
    }
    report.decoded_functions = regions.len();
    report.decoded_function_bytes = consumed as u64;
    let threads = std::thread::available_parallelism().map_or(1, |count| count.get().min(4));
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|err| invalid(err.to_string()))?;
    // Fixed batches bound retained call edges even when a file contains millions of direct calls.
    let groups = regions.len().div_ceil(threads).max(1);
    if !graphics.is_empty() {
        let import_batches: Vec<Vec<_>> = pool.install(|| {
            regions
                .par_chunks(groups)
                .map(|regions| {
                    scan_regions(regions, report.image_base, |rva, instruction, inst| {
                        let iat_rva = address_rva(inst.ip_rel_memory_address(), report.image_base)?;
                        if !inst.is_ip_rel_memory_operand() || !graphics.contains_key(&iat_rva) {
                            return None;
                        }
                        Some(ImportReference {
                            instruction_rva: instruction,
                            function_rva: rva,
                            iat_rva,
                            kind: match inst.flow_control() {
                                FlowControl::IndirectCall => "iat_call",
                                FlowControl::IndirectBranch => "iat_jump",
                                _ => "iat_reference",
                            }
                            .into(),
                        })
                    })
                })
                .collect()
        });
        let import_count: usize = import_batches.iter().map(Vec::len).sum();
        report.graphics_import_references = import_batches
            .into_iter()
            .flatten()
            .take(MAX_REFERENCES)
            .collect();
        let mut frontier: BTreeSet<_> = report
            .graphics_import_references
            .iter()
            .map(|reference| reference.function_rva)
            .collect();
        let mut call_count = 0;
        let mut visited = frontier.clone();
        for _ in 0..options.caller_depth.min(3) {
            if frontier.is_empty() || call_count >= MAX_REFERENCES {
                break;
            }
            let callers: Vec<Vec<_>> = pool.install(|| {
                regions
                    .par_chunks(groups)
                    .map(|regions| {
                        scan_regions(regions, report.image_base, |rva, instruction, inst| {
                            if inst.flow_control() != FlowControl::Call {
                                return None;
                            }
                            let target_rva =
                                address_rva(inst.near_branch_target(), report.image_base)?;
                            frontier.contains(&target_rva).then_some(CallReference {
                                instruction_rva: instruction,
                                caller_rva: rva,
                                target_rva,
                            })
                        })
                    })
                    .collect()
            });
            let previous = call_count;
            call_count += callers.iter().map(Vec::len).sum::<usize>();
            let mut next = BTreeSet::new();
            for caller in callers
                .into_iter()
                .flatten()
                .take(MAX_REFERENCES - previous)
            {
                if visited.insert(caller.caller_rva) {
                    next.insert(caller.caller_rva);
                }
                report.direct_calls_to_graphics_functions.push(caller);
            }
            frontier = next;
        }
        if import_count > MAX_REFERENCES || call_count > MAX_REFERENCES {
            report
                .notices
                .push("Static reference budget reached. Some relationships may be omitted.".into());
        }
    }
    let shader_addresses: BTreeMap<_, _> = report
        .shader_containers
        .iter()
        .enumerate()
        .filter_map(|(index, shader)| {
            report.sections.iter().find_map(|section| {
                let offset = shader.file_offset.checked_sub(section.file_offset?)?;
                if offset.checked_add(u64::from(shader.size))? > section.file_size? {
                    return None;
                }
                let va = section.address.checked_add(offset)?;
                Some((va, index))
            })
        })
        .collect();
    if !shader_addresses.is_empty() {
        let batches: Vec<Vec<_>> = pool.install(|| {
            regions
                .par_chunks(groups)
                .map(|regions| {
                    scan_regions(
                        regions,
                        report.image_base,
                        |function_rva, instruction_rva, instruction| {
                            if !instruction.is_ip_rel_memory_operand() {
                                return None;
                            }
                            let &shader_index =
                                shader_addresses.get(&instruction.ip_rel_memory_address())?;
                            Some(ShaderReference {
                                function_rva,
                                instruction_rva,
                                shader_index,
                            })
                        },
                    )
                })
                .collect()
        });
        if batches.iter().map(Vec::len).sum::<usize>() > MAX_REFERENCES {
            report
                .notices
                .push("Shader reference budget reached.".into());
        }
        report.shader_references = batches.into_iter().flatten().take(MAX_REFERENCES).collect();
    }
    if report.unwind_functions > report.decoded_functions && options.max_code_bytes > 0 {
        report
            .notices
            .push("Function scanning reached the requested byte budget.".into());
    }
    report.notices.push("The x64 pass linearly decodes file-backed unwind ranges. Leaf functions and indirect call targets can be absent, and embedded data can yield false candidates.".into());
    Ok(())
}

fn address_rva(address: u64, base: u64) -> Option<u32> {
    u32::try_from(address.checked_sub(base)?).ok()
}

fn scan_regions<T>(
    regions: &[(u32, &[u8])],
    base: u64,
    predicate: impl Fn(u32, u32, &iced_x86::Instruction) -> Option<T>,
) -> Vec<T> {
    let mut out = Vec::new();
    for &(rva, bytes) in regions {
        let Some(ip) = base.checked_add(u64::from(rva)) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
        for inst in &mut decoder {
            if let Some(instruction) = address_rva(inst.ip(), base)
                && let Some(reference) = predicate(rva, instruction, &inst)
            {
                out.push(reference);
                if out.len() > MAX_REFERENCES {
                    return out;
                }
            }
        }
    }
    out
}

fn shader_containers(bytes: &[u8]) -> Vec<ShaderContainer> {
    let mut found = Vec::new();
    let mut hash_bytes = 0usize;
    for (offset, candidate) in bytes.iter().enumerate() {
        if *candidate != b'D' || offset + 32 > bytes.len() {
            continue;
        }
        let header = &bytes[offset..];
        if &header[..4] == b"DXBC" {
            let length = u32::from_le_bytes(header[24..28].try_into().unwrap());
            let chunks = u32::from_le_bytes(header[28..32].try_into().unwrap()) as usize;
            if chunks == 0
                || chunks > 256
                || length as usize > header.len()
                || (length as usize) < 32 + chunks * 4
            {
                continue;
            }
            let valid = header[32..32 + chunks * 4]
                .as_chunks::<4>()
                .0
                .iter()
                .all(|entry| {
                    let start = u32::from_le_bytes(*entry) as usize;
                    if start < 32 + chunks * 4 || start.saturating_add(8) > length as usize {
                        return false;
                    }
                    let size = u32::from_le_bytes(header[start + 4..start + 8].try_into().unwrap())
                        as usize;
                    start.saturating_add(8).saturating_add(size) <= length as usize
                });
            if valid {
                hash_bytes = hash_bytes.saturating_add(length as usize);
                if hash_bytes > 512 * 1024 * 1024 {
                    break;
                }
                found.push(ShaderContainer {
                    format: "DXBC".into(),
                    file_offset: offset as u64,
                    size: length,
                    sha256: format!("{:x}", Sha256::digest(&header[..length as usize])),
                });
            }
        }
        if found.len() == 8192 {
            break;
        }
    }
    found
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryProbe {
    pub path: String,
    pub format: String,
    pub architecture: String,
    pub is_64bit: bool,
    pub entry_rva: u32,
    pub file_bytes: u64,
    pub sha256: String,
    pub imported_dlls: Vec<String>,
    pub detected_apis: Vec<String>,
    pub supported_capture_apis: Vec<String>,
    pub unsupported_apis: Vec<String>,
    pub notes: Vec<String>,
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > MAX_BINARY_BYTES {
        return Err(invalid("binary missing or exceeds 512 MiB limit"));
    }
    let map = unsafe { memmap2::Mmap::map(&file)? };
    Ok(format!("{:x}", Sha256::digest(&map)))
}

pub fn quick_probe(path: &Path) -> Result<BinaryProbe> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_BINARY_BYTES {
        return Err(invalid("binary missing or exceeds 512 MiB limit"));
    }
    let map = unsafe { memmap2::Mmap::map(&file)? };
    let sha256 = format!("{:x}", Sha256::digest(&map));

    let mut format = "Unknown".to_owned();
    let mut architecture = "unknown".to_owned();
    let mut is_64bit = false;
    let mut entry_rva = 0u32;
    let mut dlls = BTreeSet::new();
    let mut notes = Vec::new();

    if let Ok(pe) = PeFile64::parse(&*map) {
        format = "PE32+".into();
        architecture = "x86-64".into();
        is_64bit = true;
        entry_rva = pe
            .nt_headers()
            .optional_header
            .address_of_entry_point
            .get(LE);
        if let Ok(imports) = pe_imports(&pe, 8) {
            for imp in imports {
                dlls.insert(imp.library);
            }
        }
    } else if let Ok(pe) = PeFile32::parse(&*map) {
        format = "PE32".into();
        architecture = "x86".into();
        entry_rva = pe
            .nt_headers()
            .optional_header
            .address_of_entry_point
            .get(LE);
        if let Ok(imports) = pe_imports(&pe, 4) {
            for imp in imports {
                dlls.insert(imp.library);
            }
        }
    } else {
        notes.push("Not a Windows PE32/PE32+ image.".into());
    }

    let mut detected = BTreeSet::new();
    let mut supported = BTreeSet::new();
    let mut unsupported = BTreeSet::new();

    let classify = |name: &str,
                    det: &mut BTreeSet<String>,
                    sup: &mut BTreeSet<String>,
                    unsup: &mut BTreeSet<String>| {
        let lower = name.to_ascii_lowercase();
        if lower.contains("d3d12") {
            det.insert("D3D12".into());
            sup.insert("D3D12".into());
        } else if lower.contains("vulkan-1") || lower.contains("libvulkan") {
            det.insert("Vulkan".into());
            sup.insert("Vulkan".into());
        } else if lower.contains("dxgi") {
            det.insert("DXGI".into());
        } else if lower.contains("d3d11") {
            det.insert("D3D11".into());
            unsup.insert("D3D11".into());
        } else if lower.contains("opengl32") {
            det.insert("OpenGL".into());
            unsup.insert("OpenGL".into());
        } else if lower.contains("amd_fidelityfx") || lower.contains("xboxbvhbuilder") {
            det.insert("Xbox/Upscaler".into());
        }
    };

    for dll in &dlls {
        classify(dll, &mut detected, &mut supported, &mut unsupported);
    }

    // Many runtimes (e.g. Vulkan ash / delayed D3D12 loaders) load DLLs dynamically via LoadLibrary.
    let hay = &map[..map.len().min(64 * 1024 * 1024)];
    for (needle, api, is_sup) in [
        (&b"d3d12.dll"[..], "D3D12", true),
        (&b"D3D12CreateDevice"[..], "D3D12", true),
        (&b"vulkan-1.dll"[..], "Vulkan", true),
        (&b"vkCreateInstance"[..], "Vulkan", true),
        (&b"dxgi.dll"[..], "DXGI", false),
        (&b"d3d11.dll"[..], "D3D11", false),
        (&b"opengl32.dll"[..], "OpenGL", false),
    ] {
        if hay
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
        {
            detected.insert(api.into());
            if is_sup {
                supported.insert(api.into());
            } else if matches!(api, "D3D11" | "OpenGL") {
                unsupported.insert(api.into());
            }
        }
    }

    if detected.is_empty() {
        notes.push("No direct D3D12/Vulkan/DXGI references found statically; runtime detection still engages upon launch.".into());
    }
    if !is_64bit {
        notes.push(
            "Live RenderLab capture hook currently supports 64-bit PE32+ executables only.".into(),
        );
    }

    Ok(BinaryProbe {
        path: path.to_string_lossy().into_owned(),
        format,
        architecture,
        is_64bit,
        entry_rva,
        file_bytes: meta.len(),
        sha256,
        imported_dlls: dlls.into_iter().collect(),
        detected_apis: detected.into_iter().collect(),
        supported_capture_apis: supported.into_iter().collect(),
        unsupported_apis: unsupported.into_iter().collect(),
        notes,
    })
}

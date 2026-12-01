use crate::binary::{self, BinaryReport, StaticOptions};
use crate::{Result, invalid};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const PROJECT_ID: u32 = 0x524c5632;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct Architecture {
    pub source: PathBuf,
    pub binary: BinaryReport,
    /// Evidence families, not recovered source-code subsystem boundaries.
    pub families: BTreeMap<String, Vec<u32>>,
}

#[derive(Debug, Serialize)]
pub struct FunctionRow {
    pub rva: u32,
    pub size: u32,
    pub evidence: &'static str,
}

#[derive(Debug, Serialize)]
pub struct AssemblyLine {
    pub rva: u32,
    pub text: String,
}

#[derive(Debug, Serialize)]
pub struct FunctionDetail<'a> {
    pub function: FunctionRow,
    pub file_offset: Option<u64>,
    pub imports: Vec<(&'a binary::ImportReference, &'a binary::ImportEntry)>,
    pub callers: Vec<&'a binary::CallReference>,
    pub callees: Vec<&'a binary::CallReference>,
    pub shaders: Vec<(&'a binary::ShaderReference, &'a binary::ShaderContainer)>,
    pub assembly: Vec<AssemblyLine>,
    pub assembly_omitted: bool,
    pub assembly_error: Option<String>,
}

impl Architecture {
    pub fn analyze(path: &Path, code_mib: usize) -> Result<Self> {
        let source = path.canonicalize()?;
        let mut binary = binary::analyze(
            &source,
            StaticOptions {
                max_code_bytes: code_mib.clamp(1, 256) * 1024 * 1024,
                function_sample: binary::MAX_FUNCTIONS,
                caller_depth: 2,
            },
        )?;
        binary
            .unwind_function_sample
            .sort_unstable_by_key(|function| function.start_rva);
        binary
            .unwind_function_sample
            .dedup_by_key(|function| function.start_rva);
        let mut families = BTreeMap::<String, BTreeSet<u32>>::new();
        let by_rva: BTreeMap<_, _> = binary
            .imports
            .iter()
            .filter_map(|import| Some((import.iat_rva?, import.graphics_family.as_ref()?)))
            .collect();
        for reference in &binary.graphics_import_references {
            if let Some(family) = by_rva.get(&reference.iat_rva) {
                families
                    .entry((*family).clone())
                    .or_default()
                    .insert(reference.function_rva);
            }
        }
        let families = families
            .into_iter()
            .map(|(name, ids)| (name, ids.into_iter().collect()))
            .collect();
        Ok(Self {
            source,
            binary,
            families,
        })
    }

    pub fn find(&self, family: &str, query: &str, offset: usize) -> (usize, Vec<FunctionRow>) {
        let query = query
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_uppercase();
        let needle = query.as_bytes();
        let matches = |f: &&binary::Function| {
            if needle.is_empty() {
                return true;
            }
            if needle.len() > 8 {
                return false;
            }
            let hex = std::array::from_fn::<_, 8, _>(|i| {
                b"0123456789ABCDEF"[((f.start_rva >> (28 - i * 4)) & 15) as usize]
            });
            hex.windows(needle.len()).any(|part| part == needle)
        };
        let index = &self.binary.unwind_function_sample;
        if let Some(rvas) = self.families.get(family) {
            let selected: Vec<_> = rvas
                .iter()
                .filter_map(|&id| self.function(id))
                .filter(matches)
                .collect();
            (
                selected.len(),
                selected
                    .into_iter()
                    .skip(offset)
                    .take(100)
                    .map(|f| self.row(f, true))
                    .collect(),
            )
        } else if !family.is_empty() {
            (0, Vec::new())
        } else {
            let total = if needle.is_empty() {
                index.len()
            } else {
                index.iter().filter(matches).count()
            };
            let rows = index
                .iter()
                .filter(matches)
                .skip(offset)
                .take(100)
                .map(|f| {
                    self.row(
                        f,
                        self.families
                            .values()
                            .any(|ids| ids.binary_search(&f.start_rva).is_ok()),
                    )
                })
                .collect();
            (total, rows)
        }
    }

    fn function(&self, rva: u32) -> Option<&binary::Function> {
        let functions = &self.binary.unwind_function_sample;
        functions
            .binary_search_by_key(&rva, |function| function.start_rva)
            .ok()
            .map(|index| &functions[index])
    }

    fn row(&self, function: &binary::Function, graphics: bool) -> FunctionRow {
        FunctionRow {
            rva: function.start_rva,
            size: function.end_rva - function.start_rva,
            evidence: if graphics {
                "Graphics IAT reference"
            } else {
                "PE unwind range"
            },
        }
    }

    pub fn inspect(&self, rva: u32, include_assembly: bool) -> Result<FunctionDetail<'_>> {
        let func = self
            .function(rva)
            .ok_or_else(|| invalid("RVA is not an indexed function start"))?;
        let imports = self
            .binary
            .graphics_import_references
            .iter()
            .filter(|reference| reference.function_rva == rva)
            .take(128)
            .filter_map(|reference| {
                let import = self
                    .binary
                    .imports
                    .iter()
                    .find(|import| import.iat_rva == Some(reference.iat_rva))?;
                Some((reference, import))
            })
            .collect::<Vec<_>>();
        let callers = self
            .binary
            .direct_calls_to_graphics_functions
            .iter()
            .filter(|reference| reference.target_rva == rva)
            .take(128)
            .collect();
        let callees = self
            .binary
            .direct_calls_to_graphics_functions
            .iter()
            .filter(|reference| reference.caller_rva == rva)
            .take(128)
            .collect();
        let file_offset = self.file_offset(func);
        let mut detail = FunctionDetail {
            function: self.row(func, !imports.is_empty()),
            file_offset,
            imports,
            callers,
            callees,
            shaders: self
                .binary
                .shader_references
                .iter()
                .filter(|reference| reference.function_rva == rva)
                .take(128)
                .filter_map(|reference| {
                    Some((
                        reference,
                        self.binary.shader_containers.get(reference.shader_index)?,
                    ))
                })
                .collect(),
            assembly: Vec::new(),
            assembly_omitted: true,
            assembly_error: None,
        };
        if include_assembly && let Some(offset) = file_offset {
            match self.disassemble(func, offset) {
                Ok((lines, omitted)) => {
                    detail.assembly = lines;
                    detail.assembly_omitted = omitted;
                }
                Err(error) => detail.assembly_error = Some(error.to_string()),
            }
        }
        Ok(detail)
    }

    fn file_offset(&self, function: &binary::Function) -> Option<u64> {
        let va = self
            .binary
            .image_base
            .checked_add(u64::from(function.start_rva))?;
        let size = u64::from(function.end_rva - function.start_rva);
        self.binary.sections.iter().find_map(|section| {
            let relative = va.checked_sub(section.address)?;
            if relative.checked_add(size)? > section.file_size? {
                return None;
            }
            section.file_offset?.checked_add(relative)
        })
    }

    fn disassemble(
        &self,
        function: &binary::Function,
        offset: u64,
    ) -> Result<(Vec<AssemblyLine>, bool)> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(1);
        }
        let mut file = BufReader::new(options.open(&self.source)?);
        if file.get_ref().metadata()?.len() != self.binary.file_bytes {
            return Err(invalid("source file size changed; rescan the executable"));
        }
        // Verify identity and assemble from the same handle. This does not execute code.
        let mut hasher = Sha256::new();
        std::io::copy(
            &mut (&mut file).take(self.binary.file_bytes + 1),
            &mut hasher,
        )?;
        if format!("{:x}", hasher.finalize()) != self.binary.sha256 {
            return Err(invalid(
                "source SHA-256 differs from the indexed executable",
            ));
        }
        file.seek(SeekFrom::Start(offset))?;
        let total = function.end_rva - function.start_rva;
        let mut bytes = vec![0; total.min(8192) as usize];
        file.read_exact(&mut bytes)?;
        let mut decoder = Decoder::with_ip(
            64,
            &bytes,
            u64::from(function.start_rva),
            DecoderOptions::NONE,
        );
        let mut formatter = IntelFormatter::new();
        let mut lines = Vec::new();
        while decoder.can_decode() && lines.len() < 512 {
            let instruction = decoder.decode();
            let mut text = String::new();
            formatter.format(&instruction, &mut text);
            lines.push(AssemblyLine {
                rva: instruction.ip() as u32,
                text,
            });
        }
        Ok((lines, decoder.can_decode() || total as usize > bytes.len()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temp = tempfile::NamedTempFile::new_in(parent)?;
        let encoded = serde_json::to_vec(self)?;
        if encoded.len() as u64 > MAX_ARCHIVE_BYTES / 2 {
            return Err(invalid("research snapshot exceeds the archive budget"));
        }
        let db = rusqlite::Connection::open(temp.path())?;
        db.pragma_update(None, "application_id", PROJECT_ID)?;
        db.pragma_update(None, "user_version", 1)?;
        db.execute_batch(
            "CREATE TABLE research (id INTEGER PRIMARY KEY CHECK(id=1), snapshot BLOB NOT NULL);",
        )?;
        db.execute("INSERT INTO research(id,snapshot) VALUES(1,?1)", [encoded])?;
        drop(db);
        temp.persist_noclobber(path).map_err(|error| error.error)?;
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self> {
        if std::fs::metadata(path)?.len() > MAX_ARCHIVE_BYTES {
            return Err(invalid("research project exceeds the archive budget"));
        }
        let db = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        db.pragma_update(None, "trusted_schema", "OFF")?;
        let id: u32 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if id != PROJECT_ID || version != 1 {
            return Err(invalid("unsupported static research project"));
        }
        let encoded = db.query_row(
            "SELECT snapshot FROM research WHERE id=1 AND length(snapshot)<=?1",
            [(MAX_ARCHIVE_BYTES / 2) as i64],
            |row| row.get::<_, Vec<u8>>(0),
        )?;
        let project: Self = serde_json::from_slice(&encoded)?;
        let functions = &project.binary.unwind_function_sample;
        if functions.len() > binary::MAX_FUNCTIONS
            || functions.iter().any(|f| f.start_rva >= f.end_rva)
            || functions
                .windows(2)
                .any(|w| w[0].start_rva >= w[1].start_rva)
            || project.binary.file_bytes > 512 * 1024 * 1024
        {
            return Err(invalid("research project contains an invalid binary index"));
        }
        Ok(project)
    }
}

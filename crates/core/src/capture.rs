use crate::{Result, invalid};
use serde::{Deserialize, Serialize};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;
pub const MAX_RECORD_BYTES: usize = 128 * 1024;
pub const MAX_EVENTS: u64 = 10_000_000;
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAGIC: [u8; 8] = *b"RLC\x1a\r\n\0\0";
const VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Metadata {
    pub application: String,
    pub producer: String,
    pub graphics_api: String,
    pub guest_sha256: Option<String>,
    pub adapter: Option<String>,
    pub omitted: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum QueueKind {
    Graphics,
    Compute,
    Copy,
    Other,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CommandKind {
    Draw,
    Dispatch,
    Copy,
    Barrier,
    DispatchRays,
    BuildAccelerationStructure,
    Present,
    Other,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    Read,
    Write,
    ReadWrite,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Access {
    pub resource: u64,
    pub mode: AccessMode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Timestamps {
    pub begin: u64,
    pub end: u64,
    pub frequency_hz: u64,
}

impl Timestamps {
    pub fn duration_ns(self) -> Result<u64> {
        let ticks = self
            .end
            .checked_sub(self.begin)
            .ok_or_else(|| invalid("reversed GPU timestamp interval"))?;
        if self.frequency_hz == 0 {
            return Err(invalid("GPU timestamp frequency is zero"));
        }
        let ns = u128::from(ticks) * 1_000_000_000 / u128::from(self.frequency_hz);
        u64::try_from(ns).map_err(|_| invalid("GPU duration exceeds u64 nanoseconds"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub cpu_ns: Option<u64>,
    pub cpu_thread: Option<u64>,
    pub payload: Payload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Payload {
    BeginFrame {
        id: u64,
        label: String,
    },
    EndFrame {
        id: u64,
    },
    Queue {
        id: u64,
        kind: QueueKind,
        label: String,
    },
    ResourceCreate {
        id: u64,
        label: String,
        kind: String,
        bytes: Option<u64>,
    },
    ResourceDestroy {
        id: u64,
    },
    Pipeline {
        id: u64,
        label: String,
        shader_hashes: Vec<String>,
    },
    Command {
        id: u64,
        queue: u64,
        kind: CommandKind,
        label: String,
        pipeline: Option<u64>,
        accesses: Vec<Access>,
        gpu: Option<Timestamps>,
        logical_bytes: Option<u64>,
    },
    FenceSignal {
        queue: u64,
        fence: u64,
        value: u64,
    },
    FenceWait {
        queue: u64,
        fence: u64,
        value: u64,
    },
    GuestLink {
        command: u64,
        guest_operation: String,
    },
    SnapshotDigest {
        resource: u64,
        command: u64,
        sha256: String,
        byte_count: u64,
    },
    Marker {
        label: String,
    },
    Diagnostic {
        label: String,
        details: String,
    },
}

impl From<Payload> for Event {
    fn from(payload: Payload) -> Self {
        Self {
            cpu_ns: None,
            cpu_thread: None,
            payload,
        }
    }
}

pub struct Writer<W: Write> {
    stream: W,
    chunk: Vec<u8>,
    codec: zstd::bulk::Compressor<'static>,
    event_buf: Vec<u8>,
    events: u64,
    bytes: u64,
}

impl<W: Write> Writer<W> {
    pub fn new(mut stream: W, metadata: &Metadata) -> Result<Self> {
        let header = postcard::to_allocvec(metadata)?;
        if header.len() > MAX_RECORD_BYTES {
            return Err(invalid("capture metadata exceeds record limit"));
        }
        stream.write_all(&MAGIC)?;
        stream.write_all(&VERSION.to_le_bytes())?;
        stream.write_all(&(header.len() as u32).to_le_bytes())?;
        stream.write_all(&crc32fast::hash(&header).to_le_bytes())?;
        stream.write_all(&header)?;
        Ok(Self {
            stream,
            chunk: Vec::with_capacity(MAX_CHUNK_BYTES),
            codec: zstd::bulk::Compressor::new(1)?,
            event_buf: vec![0; MAX_RECORD_BYTES],
            events: 0,
            bytes: 18 + header.len() as u64,
        })
    }

    pub fn event(&mut self, event: &Event) -> Result<()> {
        if self.events >= MAX_EVENTS {
            return Err(invalid("capture event limit reached"));
        }
        let len = postcard::to_slice(event, &mut self.event_buf)?.len();
        if self.chunk.len() + 4 + len > MAX_CHUNK_BYTES {
            self.flush_chunk()?;
        }
        self.chunk.extend_from_slice(&(len as u32).to_le_bytes());
        self.chunk.extend_from_slice(&self.event_buf[..len]);
        self.events += 1;
        Ok(())
    }

    fn flush_chunk(&mut self) -> Result<()> {
        if self.chunk.is_empty() {
            return Ok(());
        }
        let compressed = self.codec.compress(&self.chunk)?;
        let stored = if compressed.len() < self.chunk.len() {
            &compressed
        } else {
            &self.chunk
        };
        let next_bytes = self.bytes.saturating_add(12 + stored.len() as u64);
        if next_bytes + 20 > MAX_FILE_BYTES {
            return Err(invalid("capture file limit reached"));
        }
        self.stream
            .write_all(&(stored.len() as u32).to_le_bytes())?;
        self.stream
            .write_all(&(self.chunk.len() as u32).to_le_bytes())?;
        self.stream
            .write_all(&crc32fast::hash(&self.chunk).to_le_bytes())?;
        self.stream.write_all(stored)?;
        self.chunk.clear();
        self.bytes = next_bytes;
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        self.flush_chunk()?;
        self.stream.write_all(&[0; 12])?;
        self.stream.write_all(&self.events.to_le_bytes())?;
        self.stream.flush()?;
        Ok(self.stream)
    }
}

pub struct Reader<R: Read> {
    pub metadata: Metadata,
    stream: R,
    chunk: Vec<u8>,
    storage: Vec<u8>,
    codec: zstd::bulk::Decompressor<'static>,
    offset: usize,
    events: u64,
    bytes: u64,
    finished: bool,
}

impl Reader<BufReader<std::fs::File>> {
    pub fn open(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > MAX_FILE_BYTES {
            return Err(invalid(
                "capture must be a regular file within the size limit",
            ));
        }
        Self::new(BufReader::new(file))
    }
}

impl<R: Read> Reader<R> {
    pub fn new(mut stream: R) -> Result<Self> {
        if read_array::<8>(&mut stream)? != MAGIC {
            return Err(invalid("invalid RenderLab capture signature"));
        }
        let version = u16::from_le_bytes(read_array(&mut stream)?);
        if version != VERSION {
            return Err(invalid(format!("unsupported capture version {version}")));
        }
        let len = read_u32(&mut stream)? as usize;
        let checksum = read_u32(&mut stream)?;
        if len == 0 || len > MAX_RECORD_BYTES {
            return Err(invalid("invalid metadata length"));
        }
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes)?;
        if crc32fast::hash(&bytes) != checksum {
            return Err(invalid("metadata checksum mismatch"));
        }
        let metadata = decode_record(&bytes)?;
        Ok(Self {
            metadata,
            stream,
            chunk: Vec::new(),
            storage: Vec::new(),
            codec: {
                let mut codec = zstd::bulk::Decompressor::new()?;
                codec.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(20))?;
                codec
            },
            offset: 0,
            events: 0,
            bytes: 18 + len as u64,
            finished: false,
        })
    }

    pub fn next_event(&mut self) -> Result<Option<Event>> {
        if self.finished {
            return Ok(None);
        }
        if self.offset == self.chunk.len() && !self.read_chunk()? {
            return Ok(None);
        }
        let remaining = &self.chunk[self.offset..];
        let len_bytes = remaining
            .get(..4)
            .ok_or_else(|| invalid("truncated record length"))?;
        let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
        if len == 0 || len > MAX_RECORD_BYTES || len > remaining.len() - 4 {
            return Err(invalid("invalid capture record length"));
        }
        if self.events >= MAX_EVENTS {
            return Err(invalid("capture event limit exceeded"));
        }
        let event = decode_record(&remaining[4..4 + len])?;
        self.offset += 4 + len;
        self.events += 1;
        Ok(Some(event))
    }

    fn read_chunk(&mut self) -> Result<bool> {
        let stored = read_u32(&mut self.stream)? as usize;
        let raw = read_u32(&mut self.stream)? as usize;
        let checksum = read_u32(&mut self.stream)?;
        self.bytes = self.bytes.saturating_add(12 + stored as u64);
        if self.bytes + 8 > MAX_FILE_BYTES {
            return Err(invalid("capture file limit exceeded"));
        }
        if stored == 0 && raw == 0 && checksum == 0 {
            let count = u64::from_le_bytes(read_array(&mut self.stream)?);
            if count != self.events {
                return Err(invalid("capture footer event count does not match"));
            }
            if self.stream.read(&mut [0u8])? != 0 {
                return Err(invalid("unexpected bytes after capture footer"));
            }
            self.finished = true;
            return Ok(false);
        }
        if stored == 0 || raw > MAX_CHUNK_BYTES || stored > raw {
            return Err(invalid("invalid capture chunk size"));
        }
        self.chunk.resize(raw, 0);
        if stored == raw {
            self.stream.read_exact(&mut self.chunk)?;
        } else {
            self.storage.resize(stored, 0);
            self.stream.read_exact(&mut self.storage)?;
            let n = self
                .codec
                .decompress_to_buffer(&self.storage, &mut self.chunk)?;
            if n != raw {
                return Err(invalid("capture decompressed to unexpected length"));
            }
        }
        if crc32fast::hash(&self.chunk) != checksum {
            return Err(invalid("capture chunk checksum mismatch"));
        }
        self.offset = 0;
        Ok(true)
    }
}

fn decode_record<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(invalid("trailing bytes in capture record"));
    }
    Ok(value)
}

fn read_u32(stream: &mut impl Read) -> Result<u32> {
    Ok(u32::from_le_bytes(read_array(stream)?))
}

fn read_array<const N: usize>(stream: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn write_file(
    path: &Path,
    metadata: &Metadata,
    write: impl FnOnce(&mut Writer<BufWriter<&mut std::fs::File>>) -> Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    let mut writer = Writer::new(BufWriter::new(temp.as_file_mut()), metadata)?;
    write(&mut writer)?;
    writer.finish()?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|err| err.error)?;
    Ok(())
}

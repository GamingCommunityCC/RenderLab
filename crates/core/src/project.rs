use crate::analysis;
use crate::{Result, invalid};
use rusqlite::{Connection, OpenFlags, params};
use serde::Serialize;
use std::path::Path;

const MIGRATION: &str = "
    PRAGMA application_id = 1380733249;
    CREATE TABLE captures (
        id INTEGER PRIMARY KEY,
        path TEXT NOT NULL UNIQUE,
        application TEXT NOT NULL,
        producer TEXT NOT NULL,
        api TEXT NOT NULL,
        event_count INTEGER NOT NULL
    );
    CREATE TABLE frames (
        capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
        id INTEGER NOT NULL,
        label TEXT NOT NULL,
        commands INTEGER NOT NULL,
        timed INTEGER NOT NULL,
        cpu_ns INTEGER,
        PRIMARY KEY (capture_id, id)
    ) WITHOUT ROWID;
    PRAGMA user_version = 1;";
const APPLICATION_ID: u32 = 1_380_733_249;

#[derive(Debug, Serialize)]
pub struct CaptureRow {
    pub id: i64,
    pub path: String,
    pub application: String,
    pub producer: String,
    pub api: String,
    pub event_count: i64,
}

#[derive(Debug, Serialize)]
pub struct FrameRow {
    pub id: i64,
    pub label: String,
    pub commands: i64,
    pub timed: i64,
    pub cpu_ns: Option<i64>,
}

pub struct Project(Connection);

impl Project {
    pub fn create(path: &Path) -> Result<Self> {
        // Reserve the path first so SQLite cannot open an unrelated existing database.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        let mut connection = Connection::open(path)?;
        let transaction = connection.transaction()?;
        transaction.execute_batch(MIGRATION)?;
        transaction.commit()?;
        Self::validate(connection)
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::validate(Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?)
    }

    pub fn open_read_only(path: &Path) -> Result<Self> {
        Self::validate(Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?)
    }

    fn validate(connection: Connection) -> Result<Self> {
        let application: u32 =
            connection.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: u32 = connection.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if application != APPLICATION_ID || version != 1 {
            return Err(invalid("unsupported RenderLab project database"));
        }
        connection.pragma_update(None, "trusted_schema", "OFF")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        Ok(Self(connection))
    }

    pub fn import(&mut self, capture: &Path) -> Result<i64> {
        let path = capture.canonicalize()?;
        let path_string = path
            .to_str()
            .ok_or_else(|| invalid("project capture path is not representable as UTF-8"))?;
        let report = analysis::analyze(&path, None)?;
        let transaction = self.0.transaction()?;
        transaction.execute("INSERT INTO captures(path, application, producer, api, event_count)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(path) DO UPDATE SET application=excluded.application, producer=excluded.producer,
                api=excluded.api, event_count=excluded.event_count",
            params![path_string, report.metadata.application, report.metadata.producer,
                report.metadata.graphics_api, report.events as i64])?;
        let id = transaction.query_row(
            "SELECT id FROM captures WHERE path=?1",
            [path_string],
            |row| row.get::<_, i64>(0),
        )?;
        transaction.execute("DELETE FROM frames WHERE capture_id=?1", [id])?;
        {
            let mut statement = transaction.prepare_cached("INSERT INTO frames(capture_id,id,label,commands,timed,cpu_ns) VALUES (?1,?2,?3,?4,?5,?6)")?;
            for frame in report.frames {
                statement.execute(params![
                    id,
                    i64::try_from(frame.id)
                        .map_err(|_| invalid("frame ID exceeds SQLite integer range"))?,
                    frame.label,
                    frame.commands as i64,
                    frame.timed_commands as i64,
                    frame
                        .cpu_duration_ns
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| invalid("CPU duration exceeds SQLite integer range"))?
                ])?;
            }
        }
        transaction.commit()?;
        Ok(id)
    }

    pub fn captures(&self, after_id: i64, limit: u32) -> Result<Vec<CaptureRow>> {
        let mut statement = self.0.prepare(
            "SELECT id,path,application,producer,api,event_count
            FROM captures WHERE id>?1 ORDER BY id LIMIT ?2",
        )?;
        let rows = statement
            .query_map(params![after_id, limit.clamp(1, 200)], |row| {
                Ok(CaptureRow {
                    id: row.get(0)?,
                    path: row.get(1)?,
                    application: row.get(2)?,
                    producer: row.get(3)?,
                    api: row.get(4)?,
                    event_count: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn frames(&self, capture_id: i64, offset: i64, limit: u32) -> Result<Vec<FrameRow>> {
        let mut statement = self.0.prepare(
            "SELECT id,label,commands,timed,cpu_ns
            FROM frames WHERE capture_id=?1 ORDER BY id LIMIT ?2 OFFSET ?3",
        )?;
        let rows = statement
            .query_map(params![capture_id, limit.clamp(1, 200), offset], |row| {
                Ok(FrameRow {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    commands: row.get(2)?,
                    timed: row.get(3)?,
                    cpu_ns: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }
}

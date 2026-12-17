use crate::{Packet, Session};
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// A session is one portable SQLite file. Packet bytes and all process metadata travel together.
pub struct SessionStore;
impl SessionStore {
    pub fn save(path: impl AsRef<Path>, session: &Session) -> Result<()> {
        let mut conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS packets(id INTEGER PRIMARY KEY, timestamp REAL NOT NULL, data BLOB NOT NULL, metadata TEXT NOT NULL); CREATE INDEX IF NOT EXISTS packet_time ON packets(timestamp); CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM packets", [])?;
        tx.execute("DELETE FROM state", [])?;
        tx.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES ('schema','1')",
            [],
        )?;
        {
            let mut stmt =
                tx.prepare("INSERT INTO packets(id,timestamp,data,metadata) VALUES (?1,?2,?3,?4)")?;
            for packet in session.packets.iter() {
                let mut metadata = packet.clone();
                metadata.data.clear();
                stmt.execute(params![
                    i64::try_from(packet.id)?,
                    packet.timestamp,
                    packet.data,
                    serde_json::to_string(&metadata)?
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO state(key,value) VALUES ('connections',?1)",
            [serde_json::to_string(&session.connections)?],
        )?;
        tx.execute(
            "INSERT INTO state(key,value) VALUES ('findings',?1)",
            [serde_json::to_string(&session.findings)?],
        )?;
        tx.execute(
            "INSERT INTO state(key,value) VALUES ('metadata',?1)",
            [serde_json::to_string(&session.metadata)?],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn load(path: impl AsRef<Path>) -> Result<Session> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let version: String = conn
            .query_row("SELECT value FROM meta WHERE key='schema'", [], |r| {
                r.get(0)
            })
            .context("Not a DeepNet session")?;
        if version != "1" {
            bail!("Unsupported DeepNet session version {version}");
        }
        let mut packets = Vec::new();
        let mut stmt = conn.prepare("SELECT data,metadata FROM packets ORDER BY id")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let json: String = row.get(1)?;
            let mut packet: Packet = serde_json::from_str(&json)?;
            packet.data = row.get(0)?;
            packets.push(packet);
        }
        let connections: String =
            conn.query_row("SELECT value FROM state WHERE key='connections'", [], |r| {
                r.get(0)
            })?;
        let findings: String =
            conn.query_row("SELECT value FROM state WHERE key='findings'", [], |r| {
                r.get(0)
            })?;
        let metadata: Option<String> = conn
            .query_row("SELECT value FROM state WHERE key='metadata'", [], |r| {
                r.get(0)
            })
            .optional()?;
        let mut buffer = crate::PacketBuffer::default();
        buffer.extend(packets);
        Ok(Session {
            packets: buffer,
            connections: serde_json::from_str(&connections)?,
            findings: serde_json::from_str(&findings)?,
            metadata: metadata
                .map(|s| serde_json::from_str(&s))
                .transpose()?
                .unwrap_or_default(),
        })
    }
}

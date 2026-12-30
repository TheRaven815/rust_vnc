//! History of finished connections, in both directions.

use rusqlite::{Row, params};

use crate::{AppStore, ConfigError};

/// How many connections are kept.
const MAX_ENTRIES: i64 = 500;

/// A connection that has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// `true` if someone connected to this computer.
    pub incoming: bool,
    /// Address of the other computer.
    pub peer: String,
    /// User name that was used to log in, if any.
    pub user: Option<String>,
    /// How the connection was secured.
    pub security: String,
    /// Start as UTC unix timestamp.
    pub started_unix: i64,
    /// End as UTC unix timestamp.
    pub ended_unix: i64,
}

impl HistoryEntry {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            incoming: row.get(0)?,
            peer: row.get(1)?,
            user: row.get(2)?,
            security: row.get(3)?,
            started_unix: row.get(4)?,
            ended_unix: row.get(5)?,
        })
    }
}

impl AppStore {
    /// Adds a finished connection and drops the oldest ones beyond the limit.
    pub fn add_history(&self, entry: &HistoryEntry) -> Result<(), ConfigError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO connection_history
                (incoming, peer, user, security, started_unix, ended_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                entry.incoming,
                entry.peer,
                entry.user,
                entry.security,
                entry.started_unix,
                entry.ended_unix,
            ],
        )?;
        tx.execute(
            "DELETE FROM connection_history WHERE id NOT IN
                (SELECT id FROM connection_history ORDER BY id DESC LIMIT ?1)",
            params![MAX_ENTRIES],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists the finished connections, the latest one first.
    pub fn list_history(&self) -> Result<Vec<HistoryEntry>, ConfigError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT incoming, peer, user, security, started_unix, ended_unix
             FROM connection_history
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], HistoryEntry::read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Forgets all finished connections.
    pub fn clear_history(&self) -> Result<(), ConfigError> {
        self.lock()?.execute("DELETE FROM connection_history", [])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_keeps_the_latest_connections() -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let entry = |number: i64| HistoryEntry {
            incoming: number % 2 == 0,
            peer: format!("192.0.2.10:{number}"),
            user: (number % 3 == 0).then(|| "deniz".to_owned()),
            security: "TLS".to_owned(),
            started_unix: number,
            ended_unix: number + 60,
        };
        for number in 0..MAX_ENTRIES + 3 {
            store.add_history(&entry(number))?;
        }
        let expected: Vec<_> = (3..MAX_ENTRIES + 3).rev().map(entry).collect();
        assert_eq!(store.list_history()?, expected);
        store.clear_history()?;
        assert_eq!(store.list_history()?, []);
        Ok(())
    }
}

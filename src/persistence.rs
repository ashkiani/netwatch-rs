use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    flow::PersistedBucket,
    model::{Direction, FlowKey, Traffic},
};

pub struct Database {
    connection: Connection,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "could not create data directory {}: {error}",
                    parent.display()
                )
            })?;
        }
        let connection = Connection::open(path)
            .map_err(|error| format!("could not open {}: {error}", path.display()))?;
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 CREATE TABLE IF NOT EXISTS minute_buckets (
                    flow_key TEXT NOT NULL,
                    minute_epoch INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    other_bytes INTEGER NOT NULL,
                    tx_packets INTEGER NOT NULL,
                    rx_packets INTEGER NOT NULL,
                    other_packets INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    direction INTEGER NOT NULL,
                    hostname TEXT,
                    process TEXT,
                    pid INTEGER,
                    PRIMARY KEY (flow_key, minute_epoch)
                 );
                 CREATE INDEX IF NOT EXISTS idx_minute_epoch
                    ON minute_buckets(minute_epoch);",
            )
            .map_err(|error| format!("could not initialize history database: {error}"))?;
        Ok(Self { connection })
    }

    pub fn load(&self, cutoff_epoch: i64) -> Result<Vec<PersistedBucket>, String> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT flow_key, minute_epoch, tx_bytes, rx_bytes, other_bytes,
                        tx_packets, rx_packets, other_packets, first_seen_ms,
                        last_seen_ms, direction, hostname, process, pid
                   FROM minute_buckets
                  WHERE minute_epoch >= ?1
                  ORDER BY minute_epoch",
            )
            .map_err(|error| format!("could not prepare history query: {error}"))?;
        let rows = statement
            .query_map([cutoff_epoch], |row| {
                let json: String = row.get(0)?;
                let key = serde_json::from_str::<FlowKey>(&json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        json.len(),
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(PersistedBucket {
                    key,
                    minute_epoch: row.get(1)?,
                    traffic: Traffic {
                        tx_bytes: to_u64(row.get(2)?),
                        rx_bytes: to_u64(row.get(3)?),
                        other_bytes: to_u64(row.get(4)?),
                        tx_packets: to_u64(row.get(5)?),
                        rx_packets: to_u64(row.get(6)?),
                        other_packets: to_u64(row.get(7)?),
                    },
                    first_seen_ms: row.get(8)?,
                    last_seen_ms: row.get(9)?,
                    direction: decode_direction(row.get(10)?),
                    hostname: row.get(11)?,
                    process: row.get(12)?,
                    pid: row.get::<_, Option<i64>>(13)?.map(|value| value as u32),
                })
            })
            .map_err(|error| format!("could not read history: {error}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("could not decode history: {error}"))
    }

    pub fn flush(&mut self, buckets: &[PersistedBucket], cutoff_epoch: i64) -> Result<(), String> {
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| format!("could not begin history transaction: {error}"))?;
        {
            let mut statement = transaction
                .prepare_cached(
                    "INSERT INTO minute_buckets (
                        flow_key, minute_epoch, tx_bytes, rx_bytes, other_bytes,
                        tx_packets, rx_packets, other_packets, first_seen_ms,
                        last_seen_ms, direction, hostname, process, pid
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                     ON CONFLICT(flow_key, minute_epoch) DO UPDATE SET
                        tx_bytes=excluded.tx_bytes, rx_bytes=excluded.rx_bytes,
                        other_bytes=excluded.other_bytes, tx_packets=excluded.tx_packets,
                        rx_packets=excluded.rx_packets, other_packets=excluded.other_packets,
                        first_seen_ms=excluded.first_seen_ms, last_seen_ms=excluded.last_seen_ms,
                        direction=excluded.direction, hostname=excluded.hostname,
                        process=excluded.process, pid=excluded.pid",
                )
                .map_err(|error| format!("could not prepare history update: {error}"))?;
            for bucket in buckets {
                let key = serde_json::to_string(&bucket.key)
                    .map_err(|error| format!("could not encode flow key: {error}"))?;
                statement
                    .execute(params![
                        key,
                        bucket.minute_epoch,
                        to_i64(bucket.traffic.tx_bytes),
                        to_i64(bucket.traffic.rx_bytes),
                        to_i64(bucket.traffic.other_bytes),
                        to_i64(bucket.traffic.tx_packets),
                        to_i64(bucket.traffic.rx_packets),
                        to_i64(bucket.traffic.other_packets),
                        bucket.first_seen_ms,
                        bucket.last_seen_ms,
                        encode_direction(bucket.direction),
                        bucket.hostname,
                        bucket.process,
                        bucket.pid.map(i64::from),
                    ])
                    .map_err(|error| format!("could not update history: {error}"))?;
            }
        }
        transaction
            .execute(
                "DELETE FROM minute_buckets WHERE minute_epoch < ?1",
                [cutoff_epoch],
            )
            .map_err(|error| format!("could not prune history: {error}"))?;
        transaction
            .commit()
            .map_err(|error| format!("could not commit history: {error}"))
    }

    pub fn schema_version(&self) -> Result<i64, String> {
        self.connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .optional()
            .map(|value| value.unwrap_or_default())
            .map_err(|error| error.to_string())
    }
}

fn to_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn to_u64(value: i64) -> u64 {
    value.max(0) as u64
}

fn encode_direction(direction: Direction) -> i64 {
    match direction {
        Direction::Outbound => 1,
        Direction::Inbound => 2,
        Direction::Local => 3,
        Direction::Bidirectional => 4,
        Direction::Unknown => 0,
    }
}

fn decode_direction(value: i64) -> Direction {
    match value {
        1 => Direction::Outbound,
        2 => Direction::Inbound,
        3 => Direction::Local,
        4 => Direction::Bidirectional,
        _ => Direction::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Address, Protocol};

    #[test]
    fn round_trips_a_bucket() {
        let directory = tempfile::tempdir().unwrap();
        let mut database = Database::open(&directory.path().join("history.db")).unwrap();
        let bucket = PersistedBucket {
            key: FlowKey {
                interface: "eth0".to_owned(),
                protocol: Protocol::Tcp,
                local_address: Address::Ip("192.0.2.1".parse().unwrap()),
                local_port: Some(50000),
                remote_address: Address::Ip("198.51.100.1".parse().unwrap()),
                remote_port: Some(443),
            },
            minute_epoch: 120,
            traffic: Traffic {
                tx_bytes: 10,
                rx_bytes: 20,
                ..Traffic::default()
            },
            first_seen_ms: 120_001,
            last_seen_ms: 120_999,
            direction: Direction::Outbound,
            hostname: Some("example.test".to_owned()),
            process: Some("browser".to_owned()),
            pid: Some(42),
        };
        database.flush(&[bucket], 0).unwrap();
        let loaded = database.load(0).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].traffic.rx_bytes, 20);
        assert_eq!(loaded[0].hostname.as_deref(), Some("example.test"));
    }
}

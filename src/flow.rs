use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use crate::model::{Address, Direction, FlowKey, PacketEvent, Protocol, Traffic};

const HISTORY_SECONDS: i64 = 24 * 60 * 60;

#[derive(Clone, Debug)]
pub struct FlowView {
    pub key: FlowKey,
    /// Stable discovery order. Existing flows keep their position as traffic arrives.
    pub order: u64,
    pub direction: Direction,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub hostname: Option<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub minute: Traffic,
    pub hour: Traffic,
    pub day: Traffic,
}

impl FlowView {
    pub fn matches_filter(&self, filter: &str) -> bool {
        if filter.is_empty() {
            return true;
        }
        let needle = filter.to_lowercase();
        self.key.searchable_text().contains(&needle)
            || self
                .hostname
                .as_deref()
                .is_some_and(|value| value.to_lowercase().contains(&needle))
            || self
                .process
                .as_deref()
                .is_some_and(|value| value.to_lowercase().contains(&needle))
            || self
                .pid
                .is_some_and(|value| value.to_string().contains(&needle))
    }
}

#[derive(Clone, Debug)]
pub struct PersistedBucket {
    pub key: FlowKey,
    pub minute_epoch: i64,
    pub traffic: Traffic,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub direction: Direction,
    pub hostname: Option<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug)]
struct FlowState {
    key: FlowKey,
    order: u64,
    direction: Direction,
    first_seen_ms: i64,
    last_seen_ms: i64,
    hostname: Option<String>,
    process: Option<String>,
    pid: Option<u32>,
    seconds: BTreeMap<i64, Traffic>,
    minutes: BTreeMap<i64, Traffic>,
}

impl FlowState {
    fn new(event: &PacketEvent, hostname: Option<String>, order: u64) -> Self {
        Self {
            key: event.key.clone(),
            order,
            direction: event.direction,
            first_seen_ms: event.timestamp_ms,
            last_seen_ms: event.timestamp_ms,
            hostname,
            process: None,
            pid: None,
            seconds: BTreeMap::new(),
            minutes: BTreeMap::new(),
        }
    }

    fn from_persisted(bucket: &PersistedBucket, order: u64) -> Self {
        Self {
            key: bucket.key.clone(),
            order,
            direction: bucket.direction,
            first_seen_ms: bucket.first_seen_ms,
            last_seen_ms: bucket.last_seen_ms,
            hostname: bucket.hostname.clone(),
            process: bucket.process.clone(),
            pid: bucket.pid,
            seconds: BTreeMap::new(),
            minutes: BTreeMap::new(),
        }
    }

    fn record(&mut self, event: &PacketEvent) {
        self.first_seen_ms = self.first_seen_ms.min(event.timestamp_ms);
        self.last_seen_ms = self.last_seen_ms.max(event.timestamp_ms);
        self.direction = match (self.direction, event.direction) {
            (Direction::Outbound, Direction::Inbound)
            | (Direction::Inbound, Direction::Outbound) => Direction::Bidirectional,
            (Direction::Unknown, direction) if direction != Direction::Unknown => direction,
            (direction, _) => direction,
        };
        let second = event.timestamp_ms.div_euclid(1_000);
        let minute = second.div_euclid(60) * 60;
        self.seconds
            .entry(second)
            .or_default()
            .record(event.transfer, event.wire_len);
        self.minutes
            .entry(minute)
            .or_default()
            .record(event.transfer, event.wire_len);
        self.prune(second);
    }

    fn prune(&mut self, now_second: i64) {
        let seconds_cutoff = now_second - 60;
        if self
            .seconds
            .first_key_value()
            .is_some_and(|(second, _)| *second < seconds_cutoff)
        {
            self.seconds = self.seconds.split_off(&seconds_cutoff);
        }
        let minutes_cutoff = now_second - HISTORY_SECONDS;
        if self
            .minutes
            .first_key_value()
            .is_some_and(|(minute, _)| *minute < minutes_cutoff)
        {
            self.minutes = self.minutes.split_off(&minutes_cutoff);
        }
    }

    fn totals_since(buckets: &BTreeMap<i64, Traffic>, cutoff: i64) -> Traffic {
        let mut total = Traffic::default();
        for traffic in buckets.range(cutoff..) {
            total.add_assign(*traffic.1);
        }
        total
    }

    fn view(&self, now_second: i64) -> FlowView {
        FlowView {
            key: self.key.clone(),
            order: self.order,
            direction: self.direction,
            first_seen_ms: self.first_seen_ms,
            last_seen_ms: self.last_seen_ms,
            hostname: self.hostname.clone(),
            process: self.process.clone(),
            pid: self.pid,
            minute: Self::totals_since(&self.seconds, now_second - 59),
            hour: Self::totals_since(&self.minutes, now_second - 59 * 60),
            day: Self::totals_since(&self.minutes, now_second - HISTORY_SECONDS + 60),
        }
    }
}

#[derive(Debug, Default)]
pub struct FlowTable {
    flows: HashMap<FlowKey, FlowState>,
    dns_names: HashMap<IpAddr, String>,
    dirty: HashSet<(FlowKey, i64)>,
    next_order: u64,
}

impl FlowTable {
    pub fn restore(&mut self, mut buckets: Vec<PersistedBucket>, now_ms: i64) {
        let cutoff = now_ms.div_euclid(1_000) - HISTORY_SECONDS;
        buckets.sort_by(|left, right| {
            left.first_seen_ms
                .cmp(&right.first_seen_ms)
                .then_with(|| left.key.cmp(&right.key))
                .then_with(|| left.minute_epoch.cmp(&right.minute_epoch))
        });
        for bucket in buckets {
            if bucket.minute_epoch < cutoff {
                continue;
            }
            if let (Address::Ip(ip), Some(name)) =
                (&bucket.key.remote_address, bucket.hostname.clone())
            {
                self.dns_names.insert(*ip, name);
            }
            if !self.flows.contains_key(&bucket.key) {
                let order = self.take_next_order();
                self.flows.insert(
                    bucket.key.clone(),
                    FlowState::from_persisted(&bucket, order),
                );
            }
            let state = self
                .flows
                .get_mut(&bucket.key)
                .expect("restored flow was just inserted");
            state.first_seen_ms = state.first_seen_ms.min(bucket.first_seen_ms);
            state.last_seen_ms = state.last_seen_ms.max(bucket.last_seen_ms);
            if bucket.hostname.is_some() {
                state.hostname = bucket.hostname.clone();
            }
            if bucket.process.is_some() {
                state.process = bucket.process.clone();
                state.pid = bucket.pid;
            }
            state
                .minutes
                .entry(bucket.minute_epoch)
                .or_default()
                .add_assign(bucket.traffic);
        }
    }

    pub fn record(&mut self, event: PacketEvent) {
        for (ip, name) in &event.dns_names {
            if !name.is_empty() {
                self.dns_names.insert(*ip, name.clone());
                for state in self.flows.values_mut() {
                    if state.key.remote_address == Address::Ip(*ip) {
                        state.hostname = Some(name.clone());
                    }
                }
            }
        }

        let hostname = match event.key.remote_address {
            Address::Ip(ip) => self.dns_names.get(&ip).cloned(),
            _ => None,
        };
        let minute = event.timestamp_ms.div_euclid(60_000) * 60;
        let key = event.key.clone();
        if !self.flows.contains_key(&key) {
            let order = self.take_next_order();
            self.flows
                .insert(key.clone(), FlowState::new(&event, hostname, order));
        }
        self.flows
            .get_mut(&key)
            .expect("recorded flow was just inserted")
            .record(&event);
        self.dirty.insert((key, minute));
    }

    pub fn views(&mut self, now_ms: i64) -> Vec<FlowView> {
        let now_second = now_ms.div_euclid(1_000);
        self.flows
            .retain(|_, state| state.last_seen_ms >= now_ms - HISTORY_SECONDS * 1_000);
        let mut views = self
            .flows
            .values_mut()
            .map(|state| {
                state.prune(now_second);
                state.view(now_second)
            })
            .collect::<Vec<_>>();
        views.sort_by_key(|view| view.order);
        views
    }

    pub fn apply_processes(&mut self, sockets: &HashMap<SocketIdentity, ProcessInfo>) {
        for state in self.flows.values_mut() {
            let (Address::Ip(local_ip), Address::Ip(remote_ip)) =
                (&state.key.local_address, &state.key.remote_address)
            else {
                continue;
            };
            let Some(local_port) = state.key.local_port else {
                continue;
            };
            let identity = SocketIdentity {
                protocol: state.key.protocol,
                local: SocketAddr::new(*local_ip, local_port),
                remote: state
                    .key
                    .remote_port
                    .map(|port| SocketAddr::new(*remote_ip, port)),
            };
            let fallback = SocketIdentity {
                remote: None,
                ..identity.clone()
            };
            let wildcard = SocketIdentity {
                protocol: identity.protocol,
                local: SocketAddr::new(
                    if local_ip.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    },
                    local_port,
                ),
                remote: None,
            };
            if let Some(info) = sockets
                .get(&identity)
                .or_else(|| sockets.get(&fallback))
                .or_else(|| sockets.get(&wildcard))
            {
                state.pid = Some(info.pid);
                state.process = Some(info.name.clone());
            }
        }
    }

    pub fn take_dirty(&mut self) -> Vec<PersistedBucket> {
        let dirty = std::mem::take(&mut self.dirty);
        dirty
            .into_iter()
            .filter_map(|(key, minute_epoch)| {
                let state = self.flows.get(&key)?;
                let traffic = *state.minutes.get(&minute_epoch)?;
                Some(PersistedBucket {
                    key,
                    minute_epoch,
                    traffic,
                    first_seen_ms: state.first_seen_ms,
                    last_seen_ms: state.last_seen_ms,
                    direction: state.direction,
                    hostname: state.hostname.clone(),
                    process: state.process.clone(),
                    pid: state.pid,
                })
            })
            .collect()
    }

    pub fn mark_current_buckets_dirty(&mut self) {
        for state in self.flows.values() {
            for minute in state.minutes.keys() {
                self.dirty.insert((state.key.clone(), *minute));
            }
        }
    }

    pub fn requeue(&mut self, buckets: &[PersistedBucket]) {
        self.dirty.extend(
            buckets
                .iter()
                .map(|bucket| (bucket.key.clone(), bucket.minute_epoch)),
        );
    }

    fn take_next_order(&mut self) -> u64 {
        let order = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        order
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SocketIdentity {
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
}

#[derive(Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TransferDirection;

    fn event(timestamp_ms: i64, transfer: TransferDirection, wire_len: u64) -> PacketEvent {
        let direction = match transfer {
            TransferDirection::Tx => Direction::Outbound,
            TransferDirection::Rx => Direction::Inbound,
            TransferDirection::Local => Direction::Local,
            TransferDirection::Unknown => Direction::Unknown,
        };
        PacketEvent {
            key: FlowKey {
                interface: "test0".to_owned(),
                protocol: Protocol::Udp,
                local_address: Address::Ip("192.0.2.1".parse().unwrap()),
                local_port: Some(50000),
                remote_address: Address::Ip("198.51.100.1".parse().unwrap()),
                remote_port: Some(53),
            },
            direction,
            transfer,
            timestamp_ms,
            wire_len,
            dns_names: Vec::new(),
        }
    }

    #[test]
    fn rolling_windows_separate_tx_and_rx() {
        let mut table = FlowTable::default();
        table.record(event(100_000, TransferDirection::Tx, 100));
        table.record(event(130_000, TransferDirection::Rx, 50));
        table.record(event(170_000, TransferDirection::Tx, 25));
        let view = table.views(170_000).remove(0);
        assert_eq!(view.minute.tx_bytes, 25);
        assert_eq!(view.minute.rx_bytes, 50);
        assert_eq!(view.hour.tx_bytes, 125);
        assert_eq!(view.direction, Direction::Bidirectional);
    }

    #[test]
    fn dirty_bucket_contains_accumulated_total() {
        let mut table = FlowTable::default();
        table.record(event(120_000, TransferDirection::Tx, 20));
        table.record(event(121_000, TransferDirection::Tx, 30));
        let buckets = table.take_dirty();
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].traffic.tx_bytes, 50);
    }

    #[test]
    fn active_traffic_does_not_reorder_existing_flows() {
        let mut table = FlowTable::default();
        let first = event(100_000, TransferDirection::Tx, 10);
        let mut second = event(101_000, TransferDirection::Tx, 20);
        second.key.remote_address = Address::Ip("203.0.113.9".parse().unwrap());
        table.record(first.clone());
        table.record(second.clone());

        let before = table
            .views(101_000)
            .into_iter()
            .map(|view| view.key)
            .collect::<Vec<_>>();
        table.record(event(102_000, TransferDirection::Rx, 30));
        let after = table
            .views(102_000)
            .into_iter()
            .map(|view| view.key)
            .collect::<Vec<_>>();

        assert_eq!(before, after);
    }

    #[test]
    fn inactive_flow_remains_visible_for_twenty_four_hours() {
        let mut table = FlowTable::default();
        table.record(event(100_000, TransferDirection::Tx, 10));

        assert_eq!(table.views(100_000 + HISTORY_SECONDS * 1_000 - 1).len(), 1);
        assert!(
            table
                .views(100_000 + HISTORY_SECONDS * 1_000 + 1)
                .is_empty()
        );
    }
}

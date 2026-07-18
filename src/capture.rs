use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    fs::File,
    io::{BufWriter, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crossbeam_channel::Sender;
use pcap::{Active, Capture, Device, Error as PcapError};
use pcap_file::{
    DataLink,
    pcapng::{
        PcapNgWriter,
        blocks::{
            enhanced_packet::EnhancedPacketBlock, interface_description::InterfaceDescriptionBlock,
        },
    },
};

use crate::{
    model::{FlowKey, PacketEvent},
    packet::{LocalIdentity, decode_packet},
};

const FULL_SNAPLEN: i32 = 65_535;
pub const DEFAULT_FLOW_BUFFER_MIB: usize = 1;
pub const DEFAULT_TOTAL_BUFFER_MIB: usize = 256;
pub const MIB: usize = 1024 * 1024;

/// A full packet and the normalized event derived from it.
///
/// The dashboard, retrospective buffer, and explicit row capture all consume
/// this same object. This avoids opening a second capture handle after the user
/// presses `c`, which could otherwise miss short-lived traffic.
#[derive(Clone, Debug)]
pub struct CapturedPacket {
    pub event: PacketEvent,
    pub datalink: i32,
    pub timestamp: Duration,
    pub original_len: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub is_default: bool,
}

pub fn list_devices() -> Result<Vec<DeviceInfo>, String> {
    let default_name = Device::lookup()
        // A default-route lookup can be unavailable in a sandbox even when an
        // explicitly named interface is capturable. It is only a UI convenience.
        .ok()
        .flatten()
        .map(|device| device.name);
    let devices =
        Device::list().map_err(|error| format!("could not list capture interfaces: {error}"))?;
    let mut devices = devices
        .into_iter()
        .map(|device| DeviceInfo {
            is_default: false,
            name: device.name,
            description: device.desc,
            addresses: device
                .addresses
                .into_iter()
                .map(|address| address.addr)
                .collect(),
        })
        .collect::<Vec<_>>();
    let preferred = devices
        .iter()
        .position(|device| {
            default_name.as_deref() == Some(device.name.as_str()) && has_usable_address(device)
        })
        .or_else(|| devices.iter().position(has_usable_address));
    if let Some(index) = preferred {
        devices[index].is_default = true;
    }
    Ok(devices)
}

fn has_usable_address(device: &DeviceInfo) -> bool {
    device.addresses.iter().any(|address| match address {
        IpAddr::V4(address) => {
            !address.is_loopback() && !address.is_link_local() && !address.is_unspecified()
        }
        IpAddr::V6(address) => {
            !address.is_loopback() && !address.is_unicast_link_local() && !address.is_unspecified()
        }
    })
}

#[derive(Clone, Debug, Default)]
pub struct CaptureStats {
    pub packets: u64,
    pub bytes: u64,
    pub user_dropped: u64,
    pub kernel_dropped: u64,
    pub interface_dropped: u64,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
struct SharedStats {
    packets: AtomicU64,
    bytes: AtomicU64,
    user_dropped: AtomicU64,
    kernel_dropped: AtomicU64,
    interface_dropped: AtomicU64,
    error: Mutex<Option<String>>,
}

impl SharedStats {
    fn snapshot(&self) -> CaptureStats {
        CaptureStats {
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            user_dropped: self.user_dropped.load(Ordering::Relaxed),
            kernel_dropped: self.kernel_dropped.load(Ordering::Relaxed),
            interface_dropped: self.interface_dropped.load(Ordering::Relaxed),
            error: self.error.lock().ok().and_then(|value| value.clone()),
        }
    }

    fn set_error(&self, message: impl Into<String>) {
        if let Ok(mut error) = self.error.lock() {
            *error = Some(message.into());
        }
    }
}

pub struct CaptureWorker {
    interface: String,
    stop: Arc<AtomicBool>,
    stats: Arc<SharedStats>,
    join: Option<JoinHandle<()>>,
}

impl CaptureWorker {
    pub fn start(device: DeviceInfo, local: LocalIdentity, sender: Sender<CapturedPacket>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(SharedStats::default());
        let interface = device.name.clone();
        let thread_stop = Arc::clone(&stop);
        let thread_stats = Arc::clone(&stats);
        let thread_interface = interface.clone();
        let join = thread::Builder::new()
            .name(format!("capture-{interface}"))
            .spawn(move || {
                let mut capture = match open_capture(&device.name, FULL_SNAPLEN) {
                    Ok(capture) => capture,
                    Err(error) => {
                        thread_stats.set_error(error);
                        return;
                    }
                };
                let datalink = capture.get_datalink().0;
                let mut last_stats = Instant::now();
                while !thread_stop.load(Ordering::Relaxed) {
                    match capture.next_packet() {
                        Ok(packet) => {
                            let timestamp_ms = timeval_to_millis(
                                packet.header.ts.tv_sec,
                                packet.header.ts.tv_usec,
                            );
                            let event = decode_packet(
                                &thread_interface,
                                datalink,
                                timestamp_ms,
                                u64::from(packet.header.len),
                                packet.data,
                                &local,
                            );
                            let captured = CapturedPacket {
                                event,
                                datalink,
                                timestamp: timeval_to_duration(
                                    packet.header.ts.tv_sec,
                                    packet.header.ts.tv_usec,
                                ),
                                original_len: packet.header.len,
                                data: packet.data.to_vec(),
                            };
                            thread_stats.packets.fetch_add(1, Ordering::Relaxed);
                            thread_stats
                                .bytes
                                .fetch_add(u64::from(packet.header.len), Ordering::Relaxed);
                            if sender.try_send(captured).is_err() {
                                thread_stats.user_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(PcapError::TimeoutExpired) => {}
                        Err(error) => {
                            thread_stats.set_error(format!(
                                "capture failed on {}: {error}",
                                thread_interface
                            ));
                            break;
                        }
                    }
                    if last_stats.elapsed() >= Duration::from_secs(1) {
                        if let Ok(stats) = capture.stats() {
                            thread_stats
                                .kernel_dropped
                                .store(u64::from(stats.dropped), Ordering::Relaxed);
                            thread_stats
                                .interface_dropped
                                .store(u64::from(stats.if_dropped), Ordering::Relaxed);
                        }
                        last_stats = Instant::now();
                    }
                }
            })
            .ok();
        if join.is_none() {
            stats.set_error(format!("could not start capture thread for {interface}"));
        }
        Self {
            interface,
            stop,
            stats,
            join,
        }
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub fn stats(&self) -> CaptureStats {
        self.stats.snapshot()
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for CaptureWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

fn open_capture(name: &str, snaplen: i32) -> Result<Capture<Active>, String> {
    Capture::from_device(name)
        .map_err(|error| format!("could not configure capture on {name}: {error}"))?
        .promisc(false)
        .snaplen(snaplen)
        .buffer_size(4 * 1024 * 1024)
        .timeout(100)
        .open()
        .map_err(|error| {
            format!(
                "could not open capture on {name}: {error}. Try Administrator/root or capture capabilities"
            )
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferLimits {
    pub per_flow_bytes: usize,
    pub total_bytes: usize,
}

impl Default for BufferLimits {
    fn default() -> Self {
        Self {
            per_flow_bytes: DEFAULT_FLOW_BUFFER_MIB * MIB,
            total_bytes: DEFAULT_TOTAL_BUFFER_MIB * MIB,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BufferStats {
    pub packets: usize,
    pub bytes: usize,
}

#[derive(Debug, Default)]
struct FlowBuffer {
    packets: VecDeque<CapturedPacket>,
    bytes: usize,
    last_sequence: u64,
}

/// Byte-bounded, in-memory retrospective packet storage.
///
/// Each flow retains its newest complete packets up to `per_flow_bytes`. If
/// all flow buffers reach the global cap, the least-recently-updated flow
/// buffer is evicted as one unit. This keeps both payload memory and eviction
/// bookkeeping strictly bounded.
#[derive(Debug)]
pub struct PacketBuffer {
    limits: BufferLimits,
    flows: HashMap<FlowKey, FlowBuffer>,
    total_packets: usize,
    total_bytes: usize,
    next_sequence: u64,
    evicted_flows: u64,
}

impl PacketBuffer {
    pub fn new(limits: BufferLimits) -> Self {
        Self {
            limits,
            flows: HashMap::new(),
            total_packets: 0,
            total_bytes: 0,
            next_sequence: 0,
            evicted_flows: 0,
        }
    }

    pub fn record(&mut self, packet: CapturedPacket) {
        let packet_bytes = packet.data.len();
        if packet_bytes == 0
            || packet_bytes > self.limits.per_flow_bytes
            || packet_bytes > self.limits.total_bytes
        {
            return;
        }
        let key = packet.event.key.clone();
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);

        let flow = self.flows.entry(key.clone()).or_default();
        flow.packets.push_back(packet);
        flow.bytes += packet_bytes;
        flow.last_sequence = sequence;
        self.total_packets += 1;
        self.total_bytes += packet_bytes;

        while self
            .flows
            .get(&key)
            .is_some_and(|flow| flow.bytes > self.limits.per_flow_bytes)
        {
            self.remove_oldest_packet(&key);
        }
        while self.total_bytes > self.limits.total_bytes {
            let Some(victim) = self
                .flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_sequence)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.remove_flow(&victim);
            self.evicted_flows = self.evicted_flows.saturating_add(1);
        }
    }

    pub fn snapshot(&self, key: &FlowKey) -> Vec<CapturedPacket> {
        self.flows
            .get(key)
            .map(|flow| flow.packets.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn flow_stats(&self, key: &FlowKey) -> BufferStats {
        self.flows
            .get(key)
            .map_or(BufferStats::default(), |flow| BufferStats {
                packets: flow.packets.len(),
                bytes: flow.bytes,
            })
    }

    pub fn total_stats(&self) -> BufferStats {
        BufferStats {
            packets: self.total_packets,
            bytes: self.total_bytes,
        }
    }

    pub fn limits(&self) -> BufferLimits {
        self.limits
    }

    pub fn evicted_flows(&self) -> u64 {
        self.evicted_flows
    }

    fn remove_oldest_packet(&mut self, key: &FlowKey) {
        let Some(flow) = self.flows.get_mut(key) else {
            return;
        };
        if let Some(packet) = flow.packets.pop_front() {
            flow.bytes -= packet.data.len();
            self.total_bytes -= packet.data.len();
            self.total_packets -= 1;
        }
        if flow.packets.is_empty() {
            self.flows.remove(key);
        }
    }

    fn remove_flow(&mut self, key: &FlowKey) {
        if let Some(flow) = self.flows.remove(key) {
            self.total_bytes -= flow.bytes;
            self.total_packets -= flow.packets.len();
        }
    }
}

type RowWriter = PcapNgWriter<BufWriter<File>>;

pub struct RowCapture {
    pub key: FlowKey,
    pub path: PathBuf,
    writer: Option<RowWriter>,
    stats: CaptureStats,
    buffered_packets: u64,
    buffered_bytes: u64,
}

impl RowCapture {
    pub fn start(
        key: FlowKey,
        captures_dir: &Path,
        buffered: &[CapturedPacket],
    ) -> Result<Self, String> {
        if buffered.is_empty() {
            return Err(
                "No buffered packets remain for this flow. It may predate this run or its buffer may have been evicted."
                    .to_owned(),
            );
        }
        std::fs::create_dir_all(captures_dir).map_err(|error| {
            format!(
                "could not create capture directory {}: {error}",
                captures_dir.display()
            )
        })?;
        let path = captures_dir.join(capture_filename(&key));
        let result = Self::create(key, path.clone(), buffered);
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    fn create(key: FlowKey, path: PathBuf, buffered: &[CapturedPacket]) -> Result<Self, String> {
        let datalink = buffered[0].datalink;
        if buffered
            .iter()
            .any(|packet| packet.event.key != key || packet.datalink != datalink)
        {
            return Err("buffered capture contained inconsistent flow metadata".to_owned());
        }
        let file = File::create(&path)
            .map_err(|error| format!("could not create {}: {error}", path.display()))?;
        let mut writer = new_pcapng_writer(BufWriter::new(file), datalink)?;
        let mut stats = CaptureStats::default();
        for packet in buffered {
            write_captured_packet(&mut writer, packet, &path)?;
            stats.packets = stats.packets.saturating_add(1);
            stats.bytes = stats.bytes.saturating_add(u64::from(packet.original_len));
        }
        Ok(Self {
            key,
            path,
            writer: Some(writer),
            stats,
            buffered_packets: buffered.len() as u64,
            buffered_bytes: buffered
                .iter()
                .map(|packet| u64::from(packet.original_len))
                .sum(),
        })
    }

    pub fn record(&mut self, packet: &CapturedPacket) -> Result<(), String> {
        if packet.event.key != self.key {
            return Ok(());
        }
        let Some(writer) = &mut self.writer else {
            return Ok(());
        };
        if let Err(error) = write_captured_packet(writer, packet, &self.path) {
            self.stats.error = Some(error.clone());
            self.writer = None;
            return Err(error);
        }
        self.stats.packets = self.stats.packets.saturating_add(1);
        self.stats.bytes = self
            .stats
            .bytes
            .saturating_add(u64::from(packet.original_len));
        Ok(())
    }

    pub fn stop(&mut self) {
        let Some(writer) = self.writer.take() else {
            return;
        };
        let mut file = writer.into_inner();
        if let Err(error) = file.flush() {
            self.stats.error = Some(format!("could not finish {}: {error}", self.path.display()));
        }
    }

    pub fn stats(&self) -> CaptureStats {
        self.stats.clone()
    }

    pub fn buffered_stats(&self) -> (u64, u64) {
        (self.buffered_packets, self.buffered_bytes)
    }

    pub fn is_running(&self) -> bool {
        self.writer.is_some()
    }
}

impl Drop for RowCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_captured_packet(
    writer: &mut RowWriter,
    packet: &CapturedPacket,
    path: &Path,
) -> Result<(), String> {
    write_pcapng_packet(writer, packet.timestamp, packet.original_len, &packet.data)
        .map_err(|error| format!("could not write {}: {error}", path.display()))
}

fn new_pcapng_writer<W: Write>(writer: W, datalink: i32) -> Result<PcapNgWriter<W>, String> {
    let mut writer = PcapNgWriter::new(writer)
        .map_err(|error| format!("could not initialize PCAPNG output: {error}"))?;
    writer
        .write_pcapng_block(InterfaceDescriptionBlock {
            linktype: DataLink::from(datalink as u32),
            snaplen: FULL_SNAPLEN as u32,
            options: vec![],
        })
        .map_err(|error| format!("could not write capture header: {error}"))?;
    Ok(writer)
}

fn write_pcapng_packet<W: Write>(
    writer: &mut PcapNgWriter<W>,
    timestamp: Duration,
    original_len: u32,
    data: &[u8],
) -> Result<(), String> {
    writer
        .write_pcapng_block(EnhancedPacketBlock {
            interface_id: 0,
            timestamp,
            original_len,
            data: Cow::Borrowed(data),
            options: vec![],
        })
        .map(|_| ())
        .map_err(|error| format!("could not write packet block: {error}"))
}

fn timeval_to_millis(seconds: impl Into<i64>, microseconds: impl Into<i64>) -> i64 {
    let seconds = seconds.into();
    let microseconds = microseconds.into();
    seconds
        .saturating_mul(1_000)
        .saturating_add(microseconds.div_euclid(1_000))
}

fn timeval_to_duration(seconds: impl Into<i64>, microseconds: impl Into<i64>) -> Duration {
    let seconds = seconds.into().max(0) as u64;
    let microseconds = microseconds.into().clamp(0, 999_999) as u32;
    Duration::new(seconds, microseconds * 1_000)
}

fn capture_filename(key: &FlowKey) -> String {
    let timestamp = chrono::Local::now().format("%Y%m%d-%H%M%S-%3f");
    let remote = sanitize_filename(&key.remote_address.to_string());
    let protocol = sanitize_filename(&key.protocol.to_string().to_lowercase());
    let local_port = key
        .local_port
        .map_or_else(|| "none".to_owned(), |port| port.to_string());
    format!("capture-{timestamp}-{protocol}-{remote}-from-{local_port}.pcapng")
}

fn sanitize_filename(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .take(80)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use pcap_file::pcapng::{Block, PcapNgReader};

    use super::*;
    use crate::model::{Address, Direction, PacketEvent, Protocol, TransferDirection};

    #[test]
    fn generated_pcapng_is_readable() {
        let mut writer = new_pcapng_writer(Vec::new(), 1).unwrap();
        write_pcapng_packet(&mut writer, Duration::from_millis(1_234), 4, &[1, 2, 3, 4]).unwrap();
        let bytes = writer.into_inner();

        let mut reader = PcapNgReader::new(Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_block().unwrap().unwrap(),
            Block::InterfaceDescription(_)
        ));
        let Block::EnhancedPacket(packet) = reader.next_block().unwrap().unwrap() else {
            panic!("expected an enhanced packet block");
        };
        assert_eq!(packet.original_len, 4);
        assert_eq!(packet.data.as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn per_flow_ring_keeps_the_newest_complete_packets() {
        let key = test_key("198.51.100.1");
        let mut buffer = PacketBuffer::new(BufferLimits {
            per_flow_bytes: 8,
            total_bytes: 32,
        });
        buffer.record(test_packet(key.clone(), 1, &[1, 1, 1, 1]));
        buffer.record(test_packet(key.clone(), 2, &[2, 2, 2, 2]));
        buffer.record(test_packet(key.clone(), 3, &[3, 3, 3, 3]));

        let packets = buffer.snapshot(&key);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].data, [2, 2, 2, 2]);
        assert_eq!(packets[1].data, [3, 3, 3, 3]);
        assert_eq!(buffer.total_stats().bytes, 8);
    }

    #[test]
    fn global_limit_evicts_the_least_recently_updated_flow() {
        let old = test_key("198.51.100.1");
        let new = test_key("203.0.113.2");
        let mut buffer = PacketBuffer::new(BufferLimits {
            per_flow_bytes: 8,
            total_bytes: 8,
        });
        buffer.record(test_packet(old.clone(), 1, &[1, 1, 1, 1]));
        buffer.record(test_packet(new.clone(), 2, &[2, 2, 2, 2]));
        buffer.record(test_packet(new.clone(), 3, &[3, 3, 3, 3]));

        assert!(buffer.snapshot(&old).is_empty());
        assert_eq!(buffer.snapshot(&new).len(), 2);
        assert_eq!(buffer.evicted_flows(), 1);
        assert_eq!(buffer.total_stats().bytes, 8);
    }

    #[test]
    fn row_capture_writes_buffered_history_then_live_packets() {
        let directory = tempfile::tempdir().unwrap();
        let key = test_key("198.51.100.1");
        let buffered = vec![
            test_packet(key.clone(), 1, &[1, 2, 3, 4]),
            test_packet(key.clone(), 2, &[5, 6, 7, 8]),
        ];
        let mut capture = RowCapture::start(key.clone(), directory.path(), &buffered).unwrap();
        capture
            .record(&test_packet(key, 3, &[9, 10, 11, 12]))
            .unwrap();
        capture.stop();

        assert_eq!(capture.stats().packets, 3);
        assert_eq!(capture.buffered_stats().0, 2);
        let file = File::open(&capture.path).unwrap();
        let mut reader = PcapNgReader::new(file).unwrap();
        let mut packets = Vec::new();
        while let Some(block) = reader.next_block() {
            if let Block::EnhancedPacket(packet) = block.unwrap() {
                packets.push(packet.data.into_owned());
            }
        }
        assert_eq!(
            packets,
            vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8], vec![9, 10, 11, 12]]
        );
    }

    fn test_key(remote: &str) -> FlowKey {
        FlowKey {
            interface: "test0".to_owned(),
            protocol: Protocol::Tcp,
            local_address: Address::Ip("192.0.2.1".parse().unwrap()),
            local_port: Some(50_000),
            remote_address: Address::Ip(remote.parse().unwrap()),
            remote_port: Some(443),
        }
    }

    fn test_packet(key: FlowKey, timestamp_ms: u64, data: &[u8]) -> CapturedPacket {
        CapturedPacket {
            event: PacketEvent {
                key,
                direction: Direction::Outbound,
                transfer: TransferDirection::Tx,
                timestamp_ms: timestamp_ms as i64,
                wire_len: data.len() as u64,
                dns_names: Vec::new(),
            },
            datalink: 1,
            timestamp: Duration::from_millis(timestamp_ms),
            original_len: data.len() as u32,
            data: data.to_vec(),
        }
    }
}

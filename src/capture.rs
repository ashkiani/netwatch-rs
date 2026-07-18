use std::{
    borrow::Cow,
    fs::File,
    io::Write,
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

const METADATA_SNAPLEN: i32 = 512;
const FULL_SNAPLEN: i32 = 65_535;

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
    pub fn start(device: DeviceInfo, local: LocalIdentity, sender: Sender<PacketEvent>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(SharedStats::default());
        let interface = device.name.clone();
        let thread_stop = Arc::clone(&stop);
        let thread_stats = Arc::clone(&stats);
        let thread_interface = interface.clone();
        let join = thread::Builder::new()
            .name(format!("capture-{interface}"))
            .spawn(move || {
                let mut capture = match open_capture(&device.name, METADATA_SNAPLEN) {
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
                            thread_stats.packets.fetch_add(1, Ordering::Relaxed);
                            thread_stats
                                .bytes
                                .fetch_add(u64::from(packet.header.len), Ordering::Relaxed);
                            if sender.try_send(event).is_err() {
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

pub struct RowCapture {
    pub key: FlowKey,
    pub path: PathBuf,
    stop: Arc<AtomicBool>,
    stats: Arc<SharedStats>,
    join: Option<JoinHandle<()>>,
}

impl RowCapture {
    pub fn start(key: FlowKey, local: LocalIdentity, captures_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(captures_dir).map_err(|error| {
            format!(
                "could not create capture directory {}: {error}",
                captures_dir.display()
            )
        })?;
        let path = captures_dir.join(capture_filename(&key));
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(SharedStats::default());
        let thread_stop = Arc::clone(&stop);
        let thread_stats = Arc::clone(&stats);
        let thread_key = key.clone();
        let thread_path = path.clone();
        let join = thread::Builder::new()
            .name("row-pcapng".to_owned())
            .spawn(move || {
                if let Err(error) = capture_row(
                    &thread_key,
                    &local,
                    &thread_path,
                    &thread_stop,
                    &thread_stats,
                ) {
                    thread_stats.set_error(error);
                }
            })
            .map_err(|error| format!("could not start per-row capture: {error}"))?;
        Ok(Self {
            key,
            path,
            stop,
            stats,
            join: Some(join),
        })
    }

    pub fn stats(&self) -> CaptureStats {
        self.stats.snapshot()
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
            mark_empty_capture(&self.path, &self.stats);
        }
    }

    pub fn is_running(&self) -> bool {
        self.join.as_ref().is_some_and(|join| !join.is_finished())
            && !self.stop.load(Ordering::Relaxed)
    }
}

fn mark_empty_capture(path: &Path, stats: &SharedStats) {
    let snapshot = stats.snapshot();
    if snapshot.packets != 0 {
        return;
    }
    let removed = std::fs::remove_file(path).is_ok();
    let reason = snapshot
        .error
        .unwrap_or_else(|| "no packets matched the selected flow after capture started".to_owned());
    stats.set_error(if removed {
        format!("{reason}; the empty capture file was removed")
    } else {
        reason
    });
}

impl Drop for RowCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

fn capture_row(
    key: &FlowKey,
    local: &LocalIdentity,
    path: &Path,
    stop: &AtomicBool,
    stats: &SharedStats,
) -> Result<(), String> {
    let mut capture = open_capture(&key.interface, FULL_SNAPLEN)?;
    let datalink = capture.get_datalink().0;
    let file = File::create(path)
        .map_err(|error| format!("could not create {}: {error}", path.display()))?;
    let mut writer = new_pcapng_writer(file, datalink)?;
    let mut last_stats = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        match capture.next_packet() {
            Ok(packet) => {
                let seconds = u64::try_from(packet.header.ts.tv_sec.max(0)).unwrap_or_default();
                let micros =
                    u32::try_from(packet.header.ts.tv_usec.clamp(0, 999_999)).unwrap_or_default();
                let timestamp_ms = timeval_to_millis(seconds as i64, i64::from(micros));
                let event = decode_packet(
                    &key.interface,
                    datalink,
                    timestamp_ms,
                    u64::from(packet.header.len),
                    packet.data,
                    local,
                );
                if event.key == *key {
                    write_pcapng_packet(
                        &mut writer,
                        Duration::new(seconds, micros * 1_000),
                        packet.header.len,
                        packet.data,
                    )
                    .map_err(|error| format!("could not write {}: {error}", path.display()))?;
                    stats.packets.fetch_add(1, Ordering::Relaxed);
                    stats
                        .bytes
                        .fetch_add(u64::from(packet.header.len), Ordering::Relaxed);
                }
            }
            Err(PcapError::TimeoutExpired) => {}
            Err(error) => return Err(format!("per-row capture failed: {error}")),
        }
        if last_stats.elapsed() >= Duration::from_secs(1) {
            if let Ok(pcap_stats) = capture.stats() {
                stats
                    .kernel_dropped
                    .store(u64::from(pcap_stats.dropped), Ordering::Relaxed);
                stats
                    .interface_dropped
                    .store(u64::from(pcap_stats.if_dropped), Ordering::Relaxed);
            }
            last_stats = Instant::now();
        }
    }
    if let Ok(pcap_stats) = capture.stats() {
        stats
            .kernel_dropped
            .store(u64::from(pcap_stats.dropped), Ordering::Relaxed);
        stats
            .interface_dropped
            .store(u64::from(pcap_stats.if_dropped), Ordering::Relaxed);
    }
    Ok(())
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
    fn empty_capture_is_removed_and_reported() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("empty.pcapng");
        std::fs::write(&path, [0u8; 48]).unwrap();
        let stats = SharedStats::default();

        mark_empty_capture(&path, &stats);

        assert!(!path.exists());
        let error = stats.snapshot().error.unwrap();
        assert!(error.contains("no packets matched"));
        assert!(error.contains("empty capture file was removed"));
    }
}

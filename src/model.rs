use std::{fmt, net::IpAddr};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Address {
    Ip(IpAddr),
    Mac(MacAddr),
    Label(String),
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Mac(mac) => mac.fmt(f),
            Self::Label(label) => label.fmt(f),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Arp,
    Ip(u8),
    EtherType(u16),
    LinkType(i32),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
            Self::Icmp => f.write_str("ICMP"),
            Self::Icmpv6 => f.write_str("ICMPv6"),
            Self::Arp => f.write_str("ARP"),
            Self::Ip(number) => write!(f, "IP/{number}"),
            Self::EtherType(number) => write!(f, "ETH/0x{number:04x}"),
            Self::LinkType(number) => write!(f, "DLT/{number}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Direction {
    Outbound,
    Inbound,
    Bidirectional,
    Local,
    Unknown,
}

impl Direction {
    pub fn glyph(self) -> &'static str {
        match self {
            Self::Outbound => "OUT",
            Self::Inbound => "IN",
            Self::Bidirectional => "BOTH",
            Self::Local => "LOCAL",
            Self::Unknown => "?",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferDirection {
    Tx,
    Rx,
    Local,
    Unknown,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct FlowKey {
    pub interface: String,
    pub protocol: Protocol,
    pub local_address: Address,
    pub local_port: Option<u16>,
    pub remote_address: Address,
    pub remote_port: Option<u16>,
}

impl FlowKey {
    pub fn searchable_text(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.interface,
            self.protocol,
            self.local_address,
            display_port(self.local_port),
            self.remote_address,
            display_port(self.remote_port)
        )
        .to_lowercase()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Traffic {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub other_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub other_packets: u64,
}

impl Traffic {
    pub fn record(&mut self, direction: TransferDirection, bytes: u64) {
        match direction {
            TransferDirection::Tx => {
                self.tx_bytes = self.tx_bytes.saturating_add(bytes);
                self.tx_packets = self.tx_packets.saturating_add(1);
            }
            TransferDirection::Rx => {
                self.rx_bytes = self.rx_bytes.saturating_add(bytes);
                self.rx_packets = self.rx_packets.saturating_add(1);
            }
            TransferDirection::Local => {
                // A local packet was both sent and received by this machine.
                self.tx_bytes = self.tx_bytes.saturating_add(bytes);
                self.rx_bytes = self.rx_bytes.saturating_add(bytes);
                self.tx_packets = self.tx_packets.saturating_add(1);
                self.rx_packets = self.rx_packets.saturating_add(1);
            }
            TransferDirection::Unknown => {
                self.other_bytes = self.other_bytes.saturating_add(bytes);
                self.other_packets = self.other_packets.saturating_add(1);
            }
        }
    }

    pub fn add_assign(&mut self, other: Self) {
        self.tx_bytes = self.tx_bytes.saturating_add(other.tx_bytes);
        self.rx_bytes = self.rx_bytes.saturating_add(other.rx_bytes);
        self.other_bytes = self.other_bytes.saturating_add(other.other_bytes);
        self.tx_packets = self.tx_packets.saturating_add(other.tx_packets);
        self.rx_packets = self.rx_packets.saturating_add(other.rx_packets);
        self.other_packets = self.other_packets.saturating_add(other.other_packets);
    }

    pub fn total_bytes(self) -> u64 {
        self.tx_bytes
            .saturating_add(self.rx_bytes)
            .saturating_add(self.other_bytes)
    }
}

#[derive(Clone, Debug)]
pub struct PacketEvent {
    pub key: FlowKey,
    pub direction: Direction,
    pub transfer: TransferDirection,
    pub timestamp_ms: i64,
    pub wire_len: u64,
    pub dns_names: Vec<(IpAddr, String)>,
}

pub fn display_port(port: Option<u16>) -> String {
    port.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

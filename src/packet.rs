use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::model::{
    Address, Direction, FlowKey, MacAddr, PacketEvent, Protocol, TransferDirection,
};

const DLT_NULL: i32 = 0;
const DLT_EN10MB: i32 = 1;
const DLT_RAW_BSD: i32 = 12;
const DLT_RAW: i32 = 101;
const DLT_LOOP: i32 = 108;
const DLT_LINUX_SLL: i32 = 113;
const DLT_IPV4: i32 = 228;
const DLT_IPV6: i32 = 229;
const DLT_LINUX_SLL2: i32 = 276;

#[derive(Clone, Debug, Default)]
pub struct LocalIdentity {
    ips: HashSet<IpAddr>,
    macs: HashSet<MacAddr>,
}

impl LocalIdentity {
    pub fn new(
        ips: impl IntoIterator<Item = IpAddr>,
        macs: impl IntoIterator<Item = MacAddr>,
    ) -> Self {
        Self {
            ips: ips.into_iter().collect(),
            macs: macs.into_iter().collect(),
        }
    }

    fn is_local(&self, address: &Address) -> bool {
        match address {
            Address::Ip(ip) => ip.is_loopback() || self.ips.contains(ip),
            Address::Mac(mac) => self.macs.contains(mac),
            Address::Label(_) => false,
        }
    }
}

#[derive(Debug)]
struct ParsedPacket {
    protocol: Protocol,
    source: Address,
    destination: Address,
    source_port: Option<u16>,
    destination_port: Option<u16>,
    dns_names: Vec<(IpAddr, String)>,
}

pub fn decode_packet(
    interface: &str,
    datalink: i32,
    timestamp_ms: i64,
    wire_len: u64,
    data: &[u8],
    local: &LocalIdentity,
) -> PacketEvent {
    let parsed = parse_link(datalink, data).unwrap_or_else(|| ParsedPacket {
        protocol: Protocol::LinkType(datalink),
        source: Address::Label("unknown-source".to_owned()),
        destination: Address::Label("unknown-destination".to_owned()),
        source_port: None,
        destination_port: None,
        dns_names: Vec::new(),
    });

    let source_local = local.is_local(&parsed.source);
    let destination_local = local.is_local(&parsed.destination);
    let (direction, transfer, local_address, local_port, remote_address, remote_port) =
        match (source_local, destination_local) {
            (true, false) => (
                Direction::Outbound,
                TransferDirection::Tx,
                parsed.source,
                parsed.source_port,
                parsed.destination,
                parsed.destination_port,
            ),
            (false, true) => (
                Direction::Inbound,
                TransferDirection::Rx,
                parsed.destination,
                parsed.destination_port,
                parsed.source,
                parsed.source_port,
            ),
            (true, true) => {
                let left = (parsed.source, parsed.source_port);
                let right = (parsed.destination, parsed.destination_port);
                let (local_endpoint, remote_endpoint) = if left <= right {
                    (left, right)
                } else {
                    (right, left)
                };
                (
                    Direction::Local,
                    TransferDirection::Local,
                    local_endpoint.0,
                    local_endpoint.1,
                    remote_endpoint.0,
                    remote_endpoint.1,
                )
            }
            (false, false) => {
                let left = (parsed.source.clone(), parsed.source_port);
                let right = (parsed.destination.clone(), parsed.destination_port);
                let (local_endpoint, remote_endpoint) = if left <= right {
                    (left, right)
                } else {
                    (right, left)
                };
                (
                    Direction::Unknown,
                    TransferDirection::Unknown,
                    local_endpoint.0,
                    local_endpoint.1,
                    remote_endpoint.0,
                    remote_endpoint.1,
                )
            }
        };

    PacketEvent {
        key: FlowKey {
            interface: interface.to_owned(),
            protocol: parsed.protocol,
            local_address,
            local_port,
            remote_address,
            remote_port,
        },
        direction,
        transfer,
        timestamp_ms,
        wire_len,
        dns_names: parsed.dns_names,
    }
}

fn parse_link(datalink: i32, data: &[u8]) -> Option<ParsedPacket> {
    match datalink {
        DLT_EN10MB => parse_ethernet(data),
        DLT_NULL | DLT_LOOP => parse_null_loop(data),
        DLT_RAW_BSD | DLT_RAW => parse_ip_by_version(data),
        DLT_LINUX_SLL => parse_linux_sll(data),
        DLT_LINUX_SLL2 => parse_linux_sll2(data),
        DLT_IPV4 => parse_ipv4(data),
        DLT_IPV6 => parse_ipv6(data),
        _ => None,
    }
}

fn parse_ethernet(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 14 {
        return None;
    }
    let destination = MacAddr(data[0..6].try_into().ok()?);
    let source = MacAddr(data[6..12].try_into().ok()?);
    let mut ether_type = u16::from_be_bytes(data[12..14].try_into().ok()?);
    let mut offset = 14;
    while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) {
        if data.len() < offset + 4 {
            return None;
        }
        ether_type = u16::from_be_bytes(data[offset + 2..offset + 4].try_into().ok()?);
        offset += 4;
    }
    match ether_type {
        0x0800 => parse_ipv4(data.get(offset..)?),
        0x86dd => parse_ipv6(data.get(offset..)?),
        0x0806 => parse_arp(data.get(offset..)?),
        other => Some(ParsedPacket {
            protocol: Protocol::EtherType(other),
            source: Address::Mac(source),
            destination: Address::Mac(destination),
            source_port: None,
            destination_port: None,
            dns_names: Vec::new(),
        }),
    }
}

fn parse_null_loop(data: &[u8]) -> Option<ParsedPacket> {
    let family_bytes: [u8; 4] = data.get(0..4)?.try_into().ok()?;
    let little = u32::from_le_bytes(family_bytes);
    let big = u32::from_be_bytes(family_bytes);
    let payload = data.get(4..)?;
    if matches!(little, 2) || matches!(big, 2) {
        parse_ipv4(payload)
    } else if matches!(little, 10 | 24 | 28 | 30) || matches!(big, 10 | 24 | 28 | 30) {
        parse_ipv6(payload)
    } else {
        parse_ip_by_version(payload)
    }
}

fn parse_linux_sll(data: &[u8]) -> Option<ParsedPacket> {
    let protocol = u16::from_be_bytes(data.get(14..16)?.try_into().ok()?);
    parse_ether_type(protocol, data.get(16..)?)
}

fn parse_linux_sll2(data: &[u8]) -> Option<ParsedPacket> {
    let protocol = u16::from_be_bytes(data.get(0..2)?.try_into().ok()?);
    parse_ether_type(protocol, data.get(20..)?)
}

fn parse_ether_type(ether_type: u16, payload: &[u8]) -> Option<ParsedPacket> {
    match ether_type {
        0x0800 => parse_ipv4(payload),
        0x86dd => parse_ipv6(payload),
        0x0806 => parse_arp(payload),
        other => Some(ParsedPacket {
            protocol: Protocol::EtherType(other),
            source: Address::Label("link-source".to_owned()),
            destination: Address::Label("link-destination".to_owned()),
            source_port: None,
            destination_port: None,
            dns_names: Vec::new(),
        }),
    }
}

fn parse_ip_by_version(data: &[u8]) -> Option<ParsedPacket> {
    match data.first()? >> 4 {
        4 => parse_ipv4(data),
        6 => parse_ipv6(data),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < 20 || data.len() < header_len {
        return None;
    }
    let source = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let destination = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    let protocol_number = data[9];
    let fragment = u16::from_be_bytes(data[6..8].try_into().ok()?);
    let is_first_fragment = fragment & 0x1fff == 0;
    parse_transport(
        source,
        destination,
        protocol_number,
        data.get(header_len..).unwrap_or_default(),
        is_first_fragment,
        false,
    )
}

fn parse_ipv6(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return None;
    }
    let source = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).ok()?));
    let destination = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[24..40]).ok()?));
    let mut next = data[6];
    let mut offset = 40usize;
    let mut first_fragment = true;

    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let header = data.get(offset..offset + 2)?;
                next = header[0];
                offset = offset.checked_add((usize::from(header[1]) + 1) * 8)?;
            }
            44 => {
                let header = data.get(offset..offset + 8)?;
                next = header[0];
                let fragment = u16::from_be_bytes([header[2], header[3]]);
                first_fragment = fragment & 0xfff8 == 0;
                offset += 8;
            }
            51 => {
                let header = data.get(offset..offset + 2)?;
                next = header[0];
                offset = offset.checked_add((usize::from(header[1]) + 2) * 4)?;
            }
            _ => break,
        }
        if offset > data.len() {
            return None;
        }
    }

    parse_transport(
        source,
        destination,
        next,
        data.get(offset..).unwrap_or_default(),
        first_fragment,
        true,
    )
}

fn parse_transport(
    source: IpAddr,
    destination: IpAddr,
    protocol_number: u8,
    payload: &[u8],
    first_fragment: bool,
    ipv6: bool,
) -> Option<ParsedPacket> {
    let protocol = match (ipv6, protocol_number) {
        (_, 6) => Protocol::Tcp,
        (_, 17) => Protocol::Udp,
        (false, 1) => Protocol::Icmp,
        (true, 58) => Protocol::Icmpv6,
        (_, number) => Protocol::Ip(number),
    };
    let (source_port, destination_port) = if first_fragment
        && matches!(protocol, Protocol::Tcp | Protocol::Udp)
        && payload.len() >= 4
    {
        (
            Some(u16::from_be_bytes([payload[0], payload[1]])),
            Some(u16::from_be_bytes([payload[2], payload[3]])),
        )
    } else {
        (None, None)
    };
    let dns_names = if protocol == Protocol::Udp
        && (source_port == Some(53) || destination_port == Some(53))
        && payload.len() >= 8
    {
        parse_dns_answers(&payload[8..])
    } else {
        Vec::new()
    };
    Some(ParsedPacket {
        protocol,
        source: Address::Ip(source),
        destination: Address::Ip(destination),
        source_port,
        destination_port,
        dns_names,
    })
}

fn parse_arp(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 8 {
        return None;
    }
    let protocol_type = u16::from_be_bytes(data[2..4].try_into().ok()?);
    let hardware_len = usize::from(data[4]);
    let protocol_len = usize::from(data[5]);
    let source_protocol = 8usize.checked_add(hardware_len)?;
    let destination_protocol = source_protocol
        .checked_add(protocol_len)?
        .checked_add(hardware_len)?;
    if protocol_type == 0x0800 && protocol_len == 4 {
        let source = data.get(source_protocol..source_protocol + 4)?;
        let destination = data.get(destination_protocol..destination_protocol + 4)?;
        Some(ParsedPacket {
            protocol: Protocol::Arp,
            source: Address::Ip(IpAddr::V4(Ipv4Addr::new(
                source[0], source[1], source[2], source[3],
            ))),
            destination: Address::Ip(IpAddr::V4(Ipv4Addr::new(
                destination[0],
                destination[1],
                destination[2],
                destination[3],
            ))),
            source_port: None,
            destination_port: None,
            dns_names: Vec::new(),
        })
    } else if hardware_len == 6 {
        let source_hardware = data.get(8..14)?;
        let destination_hardware_offset = source_protocol.checked_add(protocol_len)?;
        let destination_hardware =
            data.get(destination_hardware_offset..destination_hardware_offset.checked_add(6)?)?;
        Some(ParsedPacket {
            protocol: Protocol::Arp,
            source: Address::Mac(MacAddr(source_hardware.try_into().ok()?)),
            destination: Address::Mac(MacAddr(destination_hardware.try_into().ok()?)),
            source_port: None,
            destination_port: None,
            dns_names: Vec::new(),
        })
    } else {
        None
    }
}

fn parse_dns_answers(message: &[u8]) -> Vec<(IpAddr, String)> {
    if message.len() < 12 || message[2] & 0x80 == 0 {
        return Vec::new();
    }
    let questions = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answers = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let mut offset = 12usize;
    let mut question_name = None;
    for _ in 0..questions {
        let (name, next) = match read_dns_name(message, offset, 0) {
            Some(value) => value,
            None => return Vec::new(),
        };
        question_name.get_or_insert(name);
        offset = match next.checked_add(4) {
            Some(value) if value <= message.len() => value,
            _ => return Vec::new(),
        };
    }

    let mut result = Vec::new();
    for _ in 0..answers.min(128) {
        let (answer_name, next) = match read_dns_name(message, offset, 0) {
            Some(value) => value,
            None => break,
        };
        if next + 10 > message.len() {
            break;
        }
        let record_type = u16::from_be_bytes([message[next], message[next + 1]]);
        let class = u16::from_be_bytes([message[next + 2], message[next + 3]]);
        let length = usize::from(u16::from_be_bytes([message[next + 8], message[next + 9]]));
        let rdata = next + 10;
        if rdata + length > message.len() {
            break;
        }
        let name = if answer_name.is_empty() {
            question_name.clone().unwrap_or_default()
        } else {
            answer_name
        };
        if class == 1 && record_type == 1 && length == 4 {
            result.push((
                IpAddr::V4(Ipv4Addr::new(
                    message[rdata],
                    message[rdata + 1],
                    message[rdata + 2],
                    message[rdata + 3],
                )),
                name,
            ));
        } else if class == 1
            && record_type == 28
            && length == 16
            && let Ok(bytes) = <[u8; 16]>::try_from(&message[rdata..rdata + 16])
        {
            result.push((IpAddr::V6(Ipv6Addr::from(bytes)), name));
        }
        offset = rdata + length;
    }
    result
}

fn read_dns_name(message: &[u8], start: usize, depth: usize) -> Option<(String, usize)> {
    if depth > 16 || start >= message.len() {
        return None;
    }
    let mut labels = Vec::new();
    let mut offset = start;
    let mut next_offset = None;
    for _ in 0..128 {
        let length = *message.get(offset)?;
        if length == 0 {
            return Some((labels.join("."), next_offset.unwrap_or(offset + 1)));
        }
        if length & 0xc0 == 0xc0 {
            let second = *message.get(offset + 1)?;
            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(second);
            next_offset.get_or_insert(offset + 2);
            let (suffix, _) = read_dns_name(message, pointer, depth + 1)?;
            if !suffix.is_empty() {
                labels.push(suffix);
            }
            return Some((labels.join("."), next_offset.unwrap()));
        }
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        let end = offset.checked_add(1 + usize::from(length))?;
        let label = std::str::from_utf8(message.get(offset + 1..end)?).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> LocalIdentity {
        LocalIdentity::new(["192.0.2.10".parse().unwrap()], [])
    }

    #[test]
    fn decodes_outbound_tcp_ethernet() {
        let mut packet = vec![0; 14 + 20 + 20];
        packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        packet[14] = 0x45;
        packet[23] = 6;
        packet[26..30].copy_from_slice(&[192, 0, 2, 10]);
        packet[30..34].copy_from_slice(&[142, 250, 72, 14]);
        packet[34..36].copy_from_slice(&50123u16.to_be_bytes());
        packet[36..38].copy_from_slice(&443u16.to_be_bytes());

        let event = decode_packet("eth0", DLT_EN10MB, 1, 54, &packet, &identity());
        assert_eq!(event.direction, Direction::Outbound);
        assert_eq!(event.transfer, TransferDirection::Tx);
        assert_eq!(event.key.protocol, Protocol::Tcp);
        assert_eq!(event.key.local_port, Some(50123));
        assert_eq!(event.key.remote_port, Some(443));
    }

    #[test]
    fn reverse_packet_uses_same_flow_key() {
        let local = identity();
        let mut outbound = vec![0; 14 + 20 + 8];
        outbound[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        outbound[14] = 0x45;
        outbound[23] = 17;
        outbound[26..30].copy_from_slice(&[192, 0, 2, 10]);
        outbound[30..34].copy_from_slice(&[8, 8, 8, 8]);
        outbound[34..36].copy_from_slice(&53000u16.to_be_bytes());
        outbound[36..38].copy_from_slice(&53u16.to_be_bytes());
        let mut inbound = outbound.clone();
        inbound[26..30].copy_from_slice(&[8, 8, 8, 8]);
        inbound[30..34].copy_from_slice(&[192, 0, 2, 10]);
        inbound[34..36].copy_from_slice(&53u16.to_be_bytes());
        inbound[36..38].copy_from_slice(&53000u16.to_be_bytes());

        let sent = decode_packet("eth0", DLT_EN10MB, 1, 42, &outbound, &local);
        let received = decode_packet("eth0", DLT_EN10MB, 2, 42, &inbound, &local);
        assert_eq!(sent.key, received.key);
        assert_eq!(received.transfer, TransferDirection::Rx);
    }

    #[test]
    fn unknown_ethertype_is_not_discarded() {
        let mut packet = vec![0; 14];
        packet[12..14].copy_from_slice(&0x88ccu16.to_be_bytes());
        let event = decode_packet("eth0", DLT_EN10MB, 1, 14, &packet, &identity());
        assert_eq!(event.key.protocol, Protocol::EtherType(0x88cc));
    }

    #[test]
    fn malformed_packet_becomes_a_linktype_row() {
        let event = decode_packet("eth0", DLT_EN10MB, 1, 2, &[1, 2], &identity());
        assert_eq!(event.key.protocol, Protocol::LinkType(DLT_EN10MB));
    }

    #[test]
    fn local_reverse_packets_share_a_key() {
        let local = LocalIdentity::new(["127.0.0.1".parse().unwrap()], []);
        let mut first = vec![0; 20 + 20];
        first[0] = 0x45;
        first[9] = 6;
        first[12..16].copy_from_slice(&[127, 0, 0, 1]);
        first[16..20].copy_from_slice(&[127, 0, 0, 1]);
        first[20..22].copy_from_slice(&40000u16.to_be_bytes());
        first[22..24].copy_from_slice(&8080u16.to_be_bytes());
        let mut reverse = first.clone();
        reverse[20..22].copy_from_slice(&8080u16.to_be_bytes());
        reverse[22..24].copy_from_slice(&40000u16.to_be_bytes());

        let left = decode_packet("lo", DLT_RAW, 1, 40, &first, &local);
        let right = decode_packet("lo", DLT_RAW, 2, 40, &reverse, &local);
        assert_eq!(left.key, right.key);
        assert_eq!(left.transfer, TransferDirection::Local);
    }

    #[test]
    fn walks_ipv6_extension_headers() {
        let local_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let remote_ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let local = LocalIdentity::new([IpAddr::V6(local_ip)], []);
        let mut packet = vec![0; 40 + 8 + 8];
        packet[0] = 0x60;
        packet[6] = 0; // Hop-by-hop header.
        packet[8..24].copy_from_slice(&local_ip.octets());
        packet[24..40].copy_from_slice(&remote_ip.octets());
        packet[40] = 17; // UDP follows the extension header.
        packet[41] = 0; // Eight-byte extension header.
        packet[48..50].copy_from_slice(&50000u16.to_be_bytes());
        packet[50..52].copy_from_slice(&443u16.to_be_bytes());

        let event = decode_packet("eth0", DLT_IPV6, 1, 56, &packet, &local);
        assert_eq!(event.key.protocol, Protocol::Udp);
        assert_eq!(event.key.local_port, Some(50000));
        assert_eq!(event.key.remote_port, Some(443));
    }

    #[test]
    fn extracts_a_records_from_dns_answers() {
        let mut dns = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        dns.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        dns.extend_from_slice(&[0, 1, 0, 1]);
        dns.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);

        assert_eq!(
            parse_dns_answers(&dns),
            vec![("93.184.216.34".parse().unwrap(), "example.com".to_owned())]
        );
    }

    #[test]
    fn decodes_arp_as_a_flow_without_ports() {
        let mut packet = vec![0; 14 + 28];
        packet[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        packet[14..16].copy_from_slice(&1u16.to_be_bytes());
        packet[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        packet[18] = 6;
        packet[19] = 4;
        packet[20..22].copy_from_slice(&1u16.to_be_bytes());
        packet[22..28].copy_from_slice(&[0, 1, 2, 3, 4, 5]);
        packet[28..32].copy_from_slice(&[192, 0, 2, 10]);
        packet[38..42].copy_from_slice(&[192, 0, 2, 1]);

        let event = decode_packet("eth0", DLT_EN10MB, 1, 42, &packet, &identity());
        assert_eq!(event.key.protocol, Protocol::Arp);
        assert_eq!(event.direction, Direction::Outbound);
        assert_eq!(event.key.local_port, None);
        assert_eq!(event.key.remote_address.to_string(), "192.0.2.1");
    }
}

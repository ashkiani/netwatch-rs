use std::collections::HashMap;

use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, get_sockets_info};
use sysinfo::{Networks, ProcessesToUpdate, System};

use crate::{
    flow::{ProcessInfo, SocketIdentity},
    model::{MacAddr, Protocol},
};

pub struct ProcessResolver {
    system: System,
}

impl Default for ProcessResolver {
    fn default() -> Self {
        Self {
            system: System::new(),
        }
    }
}

impl ProcessResolver {
    pub fn snapshot(&mut self) -> Result<HashMap<SocketIdentity, ProcessInfo>, String> {
        self.system.refresh_processes(ProcessesToUpdate::All, true);
        let sockets = get_sockets_info(
            AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
            ProtocolFlags::TCP | ProtocolFlags::UDP,
        )
        .map_err(|error| format!("socket/process enrichment unavailable: {error}"))?;

        let mut result = HashMap::new();
        for socket in sockets {
            let Some(pid) = socket.associated_pids.first().copied() else {
                continue;
            };
            let name = self
                .system
                .process(sysinfo::Pid::from_u32(pid))
                .map(|process| process.name().to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("pid {pid}"));
            let info = ProcessInfo { pid, name };
            match socket.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp) => {
                    result.insert(
                        SocketIdentity {
                            protocol: Protocol::Tcp,
                            local: (tcp.local_addr, tcp.local_port).into(),
                            remote: Some((tcp.remote_addr, tcp.remote_port).into()),
                        },
                        info,
                    );
                }
                ProtocolSocketInfo::Udp(udp) => {
                    result.insert(
                        SocketIdentity {
                            protocol: Protocol::Udp,
                            local: (udp.local_addr, udp.local_port).into(),
                            remote: None,
                        },
                        info,
                    );
                }
            }
        }
        Ok(result)
    }
}

pub fn local_mac_addresses() -> Vec<MacAddr> {
    let networks = Networks::new_with_refreshed_list();
    networks
        .values()
        .filter_map(|network| parse_mac(&network.mac_address().to_string()))
        .collect()
}

fn parse_mac(value: &str) -> Option<MacAddr> {
    let mut bytes = [0u8; 6];
    let mut parts = value.split([':', '-']);
    for byte in &mut bytes {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() || bytes == [0; 6] {
        return None;
    }
    Some(MacAddr(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_mac_formats() {
        assert_eq!(
            parse_mac("01:23:45:67:89:ab"),
            Some(MacAddr([1, 0x23, 0x45, 0x67, 0x89, 0xab]))
        );
        assert!(parse_mac("not-a-mac").is_none());
    }
}

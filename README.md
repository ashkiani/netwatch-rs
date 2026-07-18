# netwatch-rs

A cross-platform terminal dashboard for seeing the packets that enter and leave your computer, grouped into useful bidirectional flows.

`netwatch-rs` captures packets from the interfaces you select. It is not limited to the operating system's TCP connection table: IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP, other IP protocols, unknown Ethernet types, and several common capture link formats are represented. A malformed or unfamiliar packet becomes an explicit `DLT/...` or `ETH/...` row instead of disappearing silently.

## What it does

- Groups both directions of a conversation into one flow while keeping distinct local ports separate.
- Counts complete on-wire packet lengths as TX and RX bytes over the last minute, hour, and 24 hours.
- Stores minute buckets in SQLite so the rolling history survives restarts.
- Correlates processes with TCP and UDP sockets on a best-effort basis.
- Learns hostnames passively from ordinary DNS replies without making its own network requests.
- Keeps flows visible for 24 hours. Inactive rows are dimmed instead of removed.
- Uses stable discovery order by default, so existing rows do not move and new flows append at the bottom.
- Preserves the selected flow even when an explicit alternate sort mode changes row positions.
- Filters and optionally sorts a live, adaptive terminal table.
- Starts and stops a full-packet PCAPNG capture for the selected row. The result opens in Wireshark.
- Reports packets dropped by the application, capture driver, or interface.

The main monitor retains only decoded metadata and captures the first 512 bytes needed to classify packets. A per-row capture is different: while active, it records the complete matching packets, including payload, to disk.

## Controls

On the interface screen:

| Key | Action |
| --- | --- |
| `↑` / `↓` | Move |
| `Space` | Select or deselect an interface |
| `Enter` | Start monitoring |
| `q` | Quit |

On the dashboard:

| Key | Action |
| --- | --- |
| `↑` / `↓` | Select a flow |
| `f` or `/` | Edit the text filter |
| `s` | Cycle through sort modes |
| `c` | Start a PCAPNG capture for the selected row |
| `x` | Stop and save the active row capture |
| `q` | Save history and quit |

Only one per-row capture can be active at a time. A capture begins when you press `c`; it is not retroactive. To avoid misleading empty captures, a flow with no packet in the last 15 seconds cannot start a capture. If no packet matches after capture starts, netwatch reports that clearly and removes the empty file. Successful files are saved under `netwatch-data/captures/`.
Quitting also stops and flushes an active row capture safely.

## Requirements

- Rust 1.88 or newer
- Linux: libpcap development files
- Windows: Npcap runtime and the Npcap SDK when building locally
- Administrator/root access or narrowly assigned packet-capture capabilities

### Ubuntu or Kali

Install the native dependency:

```console
sudo apt update
sudo apt install build-essential pkg-config libpcap-dev
```

After installing Rust, build first and then run the binary with capture permission:

```console
cargo build --release
sudo ./target/release/netwatch-rs
```

Instead of running the whole program as root, Linux can grant capture capabilities to that specific binary:

```console
sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/netwatch-rs
./target/release/netwatch-rs
```

Capabilities must be applied again after rebuilding the executable.

### Windows 10 or 11

Install the 64-bit MSVC Rust toolchain, [Npcap](https://npcap.com/), and the [Npcap SDK](https://npcap.com/#download). The SDK supplies `wpcap.lib` for the linker; the Npcap installer supplies the runtime driver and DLL. In the developer shell used to build, add the SDK's matching `Lib\x64` folder to `LIB`, then run:

```console
cargo build --release
target\release\netwatch-rs.exe
```

The Windows build creates two executables in `target\release`:

- `netwatch-rs.exe` is the executable you run. It locates the installed Npcap DLL directory automatically and displays a readable instruction if Npcap is missing.
- `netwatch-monitor.exe` is the internal monitor process. Keep it beside `netwatch-rs.exe`; do not launch it directly.

Npcap is not added permanently to your user or system `PATH`.

Run the terminal as Administrator if Npcap access or process attribution is denied.

## Data and privacy

The default data directory is `netwatch-data/` in the current working directory:

```text
netwatch-data/
├── netwatch.db
└── captures/
    └── capture-YYYYMMDD-HHMMSS-protocol-remote.pcapng
```

Set `NETWATCH_DATA_DIR` to use another location. The SQLite database contains flow metadata and byte counts, not packet payloads. PCAPNG files can contain private plaintext, credentials, or application data; handle them as sensitive files.

## Important interpretation notes

- "Every packet" means every packet the operating system and capture driver expose on the selected interfaces. Hardware offload, VPN architecture, virtual switches, containers, and driver policy can affect that view.
- The main capture uses non-promiscuous mode. It observes traffic addressed to/from the host plus normal broadcast/multicast traffic, not unrelated traffic from other machines.
- Hostnames come from visible classic DNS. DNS-over-HTTPS and DNS-over-TLS intentionally hide that information, so an IP can remain unnamed.
- Process attribution is inherently a race: a very short-lived socket can close before the periodic socket snapshot sees it. ICMP, ARP, and unknown protocols usually have no portable process owner.
- Hour and day totals use persisted one-minute buckets, so their boundary has up to 59 seconds of granularity. The one-minute total uses one-second buckets while the program is running.
- A `?` direction means neither endpoint matched an address assigned to the selected interfaces. This is useful for broadcast, bridged, tunnel, and unusual link-layer traffic.
- `OUT` or `IN` means traffic has so far been observed only in that direction; `BOTH` means the flow has transmitted and received. `LOCAL` has local endpoints on both sides.
- `FIRST` is when netwatch first observed the flow (including restored history), not an operating-system socket creation timestamp.
- The default `stable` sort is discovery order. Existing rows remain fixed and newly discovered flows appear at the bottom. Pressing `s` deliberately selects other sort modes, some of which can move as live totals change.
- A dim row has not produced a packet in the last 15 seconds. It remains visible until its last packet is more than 24 hours old.
- Npcap is separately licensed and is not redistributed with this project. Review its license if you use it on many Windows systems or distribute an installer.

## Development

```console
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

The reusable capture and accounting code lives in `src/lib.rs`; `src/ui.rs` is the terminal frontend. This separation is intentional so a future desktop widget can consume the same core.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the data flow and design invariants.

## License

MIT

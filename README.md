# netwatch-rs

A cross-platform terminal dashboard for seeing the packets that enter and leave your computer, grouped into useful bidirectional flows.

`netwatch-rs` captures packets from the interfaces you select. It is not limited to the operating system's TCP connection table: IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP, other IP protocols, unknown Ethernet types, and several common capture link formats are represented. A malformed or unfamiliar packet becomes an explicit `DLT/...` or `ETH/...` row instead of disappearing silently.

![netwatch-rs monitoring live network flows on Ubuntu](docs/images/netwatch-rs.png)

For more background, see the [netwatch-rs project page](https://siavash.ashkiani.com/labs/privacy/netwatch-rs/) and the LinkedIn article, [*Watching Every Packet: Seeing What Your Computer Is Talking To*](https://www.linkedin.com/pulse/watching-every-packet-seeing-what-your-computer-talking-ashkiani-rtipe).

> [!NOTE]
> Version 0.1.0 is the first public release. Treat it as early-stage software: review the limitations below and validate it in your environment before relying on its accounting or captures.

## Downloads

Prebuilt archives are published on this repository's **Releases** page:

- **Windows x86-64:** extract the ZIP and keep `netwatch-rs.exe` and `netwatch-monitor.exe` together. Install the Npcap runtime separately, then run `netwatch-rs.exe`.
- **Linux x86-64:** extract the archive, install the libpcap runtime for your distribution, grant the binary packet-capture permission, and run `netwatch-rs`.

Release archives do not include Npcap or libpcap. Every release also has a `SHA256SUMS` file for verifying downloaded assets. Rust, the Npcap SDK, and development headers are needed only when building from source.

## What it does

- Groups both directions of a conversation into one flow while keeping distinct local ports separate.
- Counts complete on-wire packet lengths as TX and RX bytes over the last minute, hour, and 24 hours.
- Stores minute buckets in SQLite so the rolling history survives restarts.
- Correlates processes with TCP and UDP sockets on a best-effort basis.
- Learns hostnames passively from ordinary DNS replies without making its own network requests.
- Keeps flows visible for 24 hours. Inactive rows are dimmed instead of removed.
- Shows newly discovered flows at the top without moving existing flows when more packets arrive.
- Keeps the highlight attached to the selected flow even when new rows are inserted above it.
- Retains a bounded full-packet memory buffer for every observed flow, including inactive flows.
- Starts a PCAPNG with the selected row's buffered history, then appends live packets until stopped.
- Filters and sorts a live, adaptive terminal table.
- Reports packets dropped by the application, capture driver, or interface.

The normal monitor captures complete packets once and uses that single stream for accounting, buffering, and explicit row captures. Packet payloads are kept only in bounded memory until you press `c`; they are not written to temporary files. By default, each flow can retain 1 MiB and all flow buffers together can retain 256 MiB.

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
| `c` | Save buffered history for the selected row and continue capturing it live |
| `x` | Stop and save the active row capture |
| `q` | Save history and quit |

Only one per-row capture can be active at a time. Pressing `c` first writes the packets still retained for that flow, then appends matching packets as they arrive. This also works for an inactive flow as long as its buffer has not been evicted. Files are saved under `netwatch-data/captures/`.
Quitting also stops and flushes an active row capture safely.

## Buffer sizing

The defaults are 1 MiB per flow and 256 MiB total. Both are adjustable when starting the program:

```console
netwatch-rs --flow-buffer-mib 2 --total-buffer-mib 512
```

On Windows after a release build:

```console
target\release\netwatch-rs.exe --flow-buffer-mib 2 --total-buffer-mib 512
```

The total must be at least as large as the per-flow limit. When one flow reaches its limit, its oldest complete packets are discarded. When all buffers reach the global limit, the least-recently-updated flow buffer is evicted. Current usage and the limit are shown in the status bar; the selected flow's retained packet count and size appear in the details panel.

## Building from source

- Rust 1.88 or newer
- Linux: libpcap development files
- Windows: Npcap runtime and the Npcap SDK when building locally
- Administrator/root access or narrowly assigned packet-capture capabilities

### Ubuntu or Kali Linux

Install the native dependency:

```console
sudo apt update
sudo apt install build-essential pkg-config libpcap-dev libcap2-bin
```

After installing Rust, build the binary:

```console
cargo build --release
```

Linux normally restricts packet capture. Grant only the raw-packet capability to this executable:

```console
sudo setcap cap_net_raw=ep ./target/release/netwatch-rs
./target/release/netwatch-rs
```

If libpcap still reports that a particular interface cannot be opened, the broader fallback is:

```console
sudo setcap cap_net_raw,cap_net_admin=ep ./target/release/netwatch-rs
```

Running with `sudo` also works, but unnecessarily runs the entire application as root and can create root-owned history and capture files. File capabilities must be applied again after rebuilding because Cargo replaces the executable.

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

People using the prebuilt Windows release need the Npcap runtime, but do not need Rust, Visual Studio, or the Npcap SDK.

## Data and privacy

The default data directory is `netwatch-data/` in the current working directory:

```text
netwatch-data/
├── netwatch.db
└── captures/
    └── capture-YYYYMMDD-HHMMSS-protocol-remote.pcapng
```

Set `NETWATCH_DATA_DIR` to use another location. The SQLite database contains flow metadata and byte counts, not packet payloads. Retrospective packet buffers exist only in memory and disappear when the program exits. PCAPNG files can contain private plaintext, credentials, or application data; handle them as sensitive files.

Do not attach `netwatch.db`, PCAP, or PCAPNG files to a public issue unless you have deliberately reviewed and sanitized their contents.

## Important interpretation notes

- "Every packet" means every packet the operating system and capture driver expose on the selected interfaces. Hardware offload, VPN architecture, virtual switches, containers, and driver policy can affect that view.
- The main capture uses non-promiscuous mode. It observes traffic addressed to/from the host plus normal broadcast/multicast traffic, not unrelated traffic from other machines.
- Hostnames come from visible classic DNS. DNS-over-HTTPS and DNS-over-TLS intentionally hide that information, so an IP can remain unnamed.
- Process attribution is inherently a race: a very short-lived socket can close before the periodic socket snapshot sees it. ICMP, ARP, and unknown protocols usually have no portable process owner.
- Retrospective buffers begin when monitoring starts and do not survive a restart. A restored history row can therefore have traffic totals but no buffered packets.
- Buffer limits count captured packet bytes. Rust collection bookkeeping and packets waiting briefly in the bounded capture channel use some additional memory.
- Hour and day totals use persisted one-minute buckets, so their boundary has up to 59 seconds of granularity. The one-minute total uses one-second buckets while the program is running.
- A `?` direction means neither endpoint matched an address assigned to the selected interfaces. This is useful for broadcast, bridged, tunnel, and unusual link-layer traffic.
- `OUT` or `IN` means traffic has so far been observed only in that direction; `BOTH` means the flow has transmitted and received. `LOCAL` has local endpoints on both sides.
- `FIRST` is when netwatch first observed the flow (including restored history), not an operating-system socket creation timestamp.
- The default sort is immutable discovery order, newest first. Existing rows do not shuffle as traffic arrives. The highlighted flow remains selected when new rows appear above it.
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

Release history is recorded in [CHANGELOG.md](CHANGELOG.md). Security issues should be reported using the process in [SECURITY.md](SECURITY.md), not through a public issue.

## License

MIT

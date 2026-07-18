# Changelog

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-07-18

### Added

- Cross-platform terminal interface with explicit capture-interface selection.
- Packet decoding for Ethernet and stacked VLANs, BSD loopback, raw IP, Linux cooked capture, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP, and unknown protocols.
- Stable bidirectional flow grouping with separate local ports and newest-first discovery order.
- Selection tracking by flow identity so new rows do not move the highlight to another flow.
- Rolling one-minute, one-hour, and 24-hour TX/RX totals.
- SQLite-backed minute history with 24-hour retention.
- Best-effort process attribution and passive DNS hostname enrichment.
- Bounded retrospective full-packet buffers, configurable per flow and globally.
- Selected-row PCAPNG capture containing retained history followed by matching live packets.
- Capture, buffer, and dropped-packet statistics.
- Dependency-free Windows launcher with clear Npcap runtime diagnostics.
- Linux and Windows continuous-integration checks.

### Security and privacy

- Normal monitoring uses non-promiscuous capture mode.
- Packet payloads are retained only in bounded memory unless the user explicitly starts a selected-row capture.
- Runtime history, packet captures, and release staging directories are excluded from Git.

### Known limitations

- Hostname and process attribution are best-effort and may be unavailable for encrypted DNS or short-lived sockets.
- Retrospective packet buffers do not survive a restart and may be evicted when their configured memory limits are reached.
- Captured traffic depends on what the operating system, driver, virtual switch, VPN, and hardware offload expose.
- Windows requires a separately installed Npcap runtime; Linux requires libpcap and packet-capture privileges.

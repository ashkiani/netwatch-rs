# Release process

This checklist keeps source, tags, binaries, and release notes aligned. Replace `0.1.0` with the version being released.

## 1. Prepare and verify the source

1. Add or verify the public repository URL in `Cargo.toml`, for example `repository = "https://github.com/OWNER/netwatch-rs"`.
2. Update `version` in `Cargo.toml` and refresh `Cargo.lock` with `cargo check`.
3. Move completed entries from `Unreleased` into a dated section in `CHANGELOG.md`.
4. Confirm that `README.md` still describes the current controls, requirements, privacy behavior, and limitations.
5. Review the complete Git history for secrets, databases, packet captures, Npcap SDK files, and build output. `.gitignore` does not remove files committed previously.
6. Run:

   ```console
   cargo fmt --all -- --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test --all-targets
   cargo build --release
   ```

7. Test live monitoring and a PCAPNG capture on every platform for which a binary will be published. Open the PCAPNG in Wireshark and confirm that it contains packets.
8. Commit the release preparation and make sure `git status` is clean.

## 2. Build the release archives

Build every archive from the exact commit that will receive the version tag. Do not include Npcap DLLs, libpcap libraries, packet captures, databases, or file capabilities.

### Windows x86-64

Build in the configured MSVC developer environment with the Npcap SDK `Lib\x64` directory in `LIB`:

```powershell
cargo build --release
$Version = "0.1.0"
$Name = "netwatch-rs-v$Version-windows-x86_64"
$Stage = Join-Path "dist" $Name
if (Test-Path $Stage) { throw "$Stage already exists; move or remove it before packaging" }
New-Item -ItemType Directory -Path $Stage
Copy-Item "target\release\netwatch-rs.exe", "target\release\netwatch-monitor.exe", "README.md", "LICENSE" -Destination $Stage
Compress-Archive -Path "$Stage\*" -DestinationPath "dist\$Name.zip"
```

Test the ZIP after extracting it into a new directory. Both executable files must remain together; users install the Npcap runtime separately.

### Linux x86-64

Build on the oldest Linux distribution version claimed as supported in the release notes:

```bash
cargo build --release
version="0.1.0"
name="netwatch-rs-v${version}-linux-x86_64"
stage="dist/${name}"
if test -e "$stage"
then
    echo "$stage already exists; move or remove it before packaging"
    exit 1
fi
mkdir -p "$stage"
cp target/release/netwatch-rs README.md LICENSE "$stage/"
tar -C dist -czf "dist/${name}.tar.gz" "$name"
```

Ordinary `cp` does not preserve the development binary's file capabilities. Confirm that the staged binary has none:

```bash
getcap "dist/netwatch-rs-v0.1.0-linux-x86_64/netwatch-rs"
```

The command should produce no output. Test the archive after extracting it into a new directory.

### Checksums

Place both completed archives in `dist/`, then generate checksums:

```bash
cd dist
sha256sum netwatch-rs-v0.1.0-windows-x86_64.zip netwatch-rs-v0.1.0-linux-x86_64.tar.gz > SHA256SUMS
sha256sum --check SHA256SUMS
```

## 3. Tag and publish

Create an annotated tag only after the release commit is final:

```console
git tag -a v0.1.0 -m "netwatch-rs v0.1.0"
git push origin main
git push origin v0.1.0
```

On GitHub, open **Releases**, choose **Draft a new release**, select tag `v0.1.0`, and use `netwatch-rs v0.1.0` as the title. Copy the relevant `CHANGELOG.md` section into the release notes and include the tested operating systems, architectures, native runtime requirements, and any known limitations.

Upload these three assets:

```text
netwatch-rs-v0.1.0-windows-x86_64.zip
netwatch-rs-v0.1.0-linux-x86_64.tar.gz
SHA256SUMS
```

Mark the first release as a pre-release until both uploaded archives have been downloaded and smoke-tested. Then edit the release and clear the pre-release checkbox.

## 4. Post-release checks

- Confirm the release tag points to the intended commit.
- Download and verify `SHA256SUMS` and both archives from GitHub.
- Confirm the Windows launcher gives clear Npcap installation guidance when Npcap is unavailable.
- Confirm the Linux binary documents its libpcap and capability requirements.
- Confirm the source archives contain no `netwatch-data`, PCAP/PCAPNG, `target`, or `dist` content.
- Start the next `Unreleased` section in `CHANGELOG.md` if needed.

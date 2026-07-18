# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| Earlier versions | No |

Only the latest patch release in a supported series receives security fixes.

## Reporting a vulnerability

Please use GitHub's **Privately report a vulnerability** option on the repository's Security page. Do not disclose an unpatched vulnerability in a public issue, discussion, pull request, packet capture, or database upload.

If private vulnerability reporting is not available, open a public issue containing no technical details and ask the maintainer to establish a private contact channel.

Include, when safely possible:

- The affected version, operating system, and architecture.
- A concise description of the impact and required conditions.
- Reproduction steps or a minimal proof of concept with sensitive traffic removed.
- Whether the issue is already public or has been reported elsewhere.

Packet captures and `netwatch.db` files can contain sensitive network metadata or payloads. Do not send them unless the maintainer explicitly requests them through a private channel and you have reviewed what they contain.

The maintainer will acknowledge the report, investigate it, and coordinate disclosure and a fix as availability permits. Please allow reasonable time for a patch before public disclosure.

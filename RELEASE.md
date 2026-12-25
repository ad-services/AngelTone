# AngelTone 0.5.2 capture hotfix (pre-release)

**Physical switch discovery validation is pending.** This build fixes the v0.5.1 failure that stopped Discover before capture started.

- Removed the unsupported Scapy AsyncSniffer timeout argument. The existing 90-second limit and Cancel button remain active.
- Adapter and capture failures now save the latest traceback locally in `%LOCALAPPDATA%\AngelTone\capture.log`.

## Installation

Download the Windows x64 ZIP and verify its SHA-256 against the accompanying checksum before extracting. Verify AngelTone.exe against the hash on this page. Install [Npcap separately](https://npcap.com/#download). This build is unsigned. Follow your organization's security policy.

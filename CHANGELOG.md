# AngelTone 0.5.2 capture hotfix (pre-release)

**Physical switch discovery validation is pending.** This build fixes the v0.5.1 failure that stopped Discover before capture started.

- Removed the unsupported Scapy AsyncSniffer timeout argument. The existing 90-second limit and Cancel button remain active.
- Adapter and capture failures now save the latest traceback locally in `%LOCALAPPDATA%\AngelTone\capture.log`.

# AngelTone 0.5.1 · maintenance release

AngelTone identifies connected switch ports by listening for CDP and LLDP. This Windows x64 release preserves the 0.5.0 interface and adds validation for advertised fields, clearer capture errors, link-loss cancellation and a guard against overlapping capture workers.

The release includes pinned build dependencies, synthetic tests, a dependency inventory and verification instructions. Npcap remains a separate prerequisite. This build is unsigned and does not update itself. A switch must advertise discovery information for results to appear.

## 0.5.0

Existing release with the redesigned interface and improved Ethernet detection.

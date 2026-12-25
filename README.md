# AngelTone

**A&D Services · Built for IT. Built by IT.**

Identify the switch and physical port connected to a Windows Ethernet adapter. AngelTone listens for Cisco Discovery Protocol (CDP) and Link Layer Discovery Protocol (LLDP) announcements. It sends no discovery probes. Discovery works offline.

## Install

1. Use a supported 64-bit Windows system with a wired Ethernet adapter. The reference build uses Windows 11 x64.
2. Obtain [Npcap from its publisher](https://npcap.com/#download) and install it separately under your organization's policy. If capture is restricted to administrators, ask IT for approved access.
3. Download the Windows x64 ZIP from the [v0.5.2 pre-release](https://github.com/ad-services/AngelTone/releases/tag/v0.5.2). It fixes the v0.5.1 error that stopped Discover before capture began. Physical switch validation is pending. Compare the ZIP's SHA-256 with the release checksum, then extract it. Run `Get-FileHash .\AngelTone.exe -Algorithm SHA256` and compare the result with the executable hash on the release page. Stop if either hash differs.
4. Run AngelTone.exe as a standard user. The executable is unsigned. Follow Windows security prompts and organizational policy. Do not bypass security controls.

AngelTone is free of charge. Npcap is separately licensed. Its free edition generally permits five installations per organization. Exceptions for specific other applications do not automatically cover AngelTone. Check [Npcap organizational terms](https://npcap.com/oem/internal.html) before deployment. No Npcap installer or driver is supplied.

## Discover a port

Use only on authorized networks. Connect the cable, select the adapter and press **Discover**. Wait up to 90 seconds or press **Cancel**. Use **Refresh** after changing connections. **Copy Results** sends the displayed fields to the system clipboard.

A fictional example is switch `edge.example`, port `Gi1/0/7`, management IP `192.0.2.9`, protocol CDP. Fields such as VLAN or platform depend on the advertisement. Results are self-reported by the network device and are not authenticated.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No Ethernet | Check cable, adapter status and link lights. Refresh and select the wired adapter. |
| Capture failed | Confirm Npcap is installed and running, and check permissions with IT. Restart after installation. |
| No result | The switch may disable CDP/LLDP, send less frequently or filter announcements. Ask the network administrator. |
| Wrong port | Check for virtual adapters, a docking station, phone or intermediate switch. Reconnect and retry. |

## Privacy and updates

If adapter initialization or capture fails, AngelTone saves the latest traceback locally in `%LOCALAPPDATA%\AngelTone\capture.log`. Review it for sensitive details before sharing.

No analytics, automatic updater, cloud account or capture export. The app displays selected fields in memory and does not save packet files. Clipboard history and sync may retain copied network details. Treat results as sensitive. Check releases manually.

See [build instructions](BUILD.md), [security reporting](SECURITY.md), [changes](CHANGELOG.md) and [third-party notices](THIRD_PARTY_NOTICES.md). AngelTone is licensed under [GPL-2.0-only](LICENSE).

# AngelTone 0.5.1

Find the switch and physical port behind a wired Windows connection. AngelTone listens for CDP and LLDP advertisements without sending discovery probes.

## Changes since 0.5.0

- Improved handling of malformed discovery data, invalid management addresses and VLAN values.
- Clearer capture errors, link-loss cancellation and protection against overlapping capture workers.
- Deferred driver initialization to keep the interface responsive.
- Updated the Windows runtime to CPython 3.14.11, OpenSSL 3.5.10 and Tcl/Tk 9.0.5.
- Added a source bundle, third-party notices, dependency inventory and checksums.

## Installation

Use Windows x64 and install [Npcap separately](https://npcap.com/#download) under its applicable license. Verify the download against SHA256SUMS.txt. The executable is unsigned. Follow your organization's security policy.

Select the Ethernet adapter and press **Discover**. Allow up to 90 seconds. Results depend on announcements from the connected network equipment. Discovery works offline. Updates are manual.

A&D Services · Built for IT. Built by IT.


[Source and documentation](https://github.com/ad-services/angeltone) · [Npcap](https://npcap.com/#download)

Build source: [3d148c6](https://github.com/ad-services/angeltone/commit/3d148c6906367c8e79ae5de84b95d68784ac6b61). The tag adds publication documentation only. Physical network testing has not been independently verified.

SHA-256 for AngelTone.exe: 4e6208945fd9ce49e1782b0fdfe2525e765960d04482419b0dd3ad676af1d112

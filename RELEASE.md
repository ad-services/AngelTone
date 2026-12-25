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

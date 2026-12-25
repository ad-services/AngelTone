# AngelTone 0.5.1 · proposed maintenance release

AngelTone identifies connected switch ports by listening for CDP and LLDP. This Windows x64 candidate preserves the 0.5.0 interface and adds validation for advertised fields, clearer capture errors, link-loss cancellation and a guard against overlapping capture workers.

The release includes pinned build dependencies, synthetic tests, a dependency inventory and verification instructions. Npcap remains a separate prerequisite. This build is unsigned and does not update itself. A switch must advertise discovery information for results to appear.

## 0.5.0

Existing release with the redesigned interface and improved Ethernet detection.

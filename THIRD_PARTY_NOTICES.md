# AngelTone 0.5.1 • distribution review

**Private review only.** The proposed project license is GPL-2.0-only. LICENSE contains the unmodified GPL v2 text. No owner authorization or third-party exception is implied. Confirm ownership of original work and AngelTone.ico. Record approval and add authorized copyright and GPL notices before distribution. Include the sources directory, build scripts, source locks and this notice with each permitted binary distribution.

## Incorporated code and assets

- Scapy 2.8.0, GPL-2.0-only. Unmodified source and GPL terms included. Source availability alone cannot resolve incompatible combinations.
- CustomTkinter 6.0.0 includes an MIT LICENSE (Tom Schimansky, 2023), despite the wheel metadata referencing CC0. Retain the MIT terms. Shape font and stock icon originate from this wheel. No separate grant was established for these two assets. Obtain clarification or replace before publication.
- Roboto Medium and Regular 2.137, copyright 2011 Google Inc., Apache-2.0. Retained unmodified as font assets. See licenses/packaging-LICENSE.APACHE. Confirm independent asset treatment.
- darkdetect 0.8.0, BSD-3-Clause. packaging 26.4, BSD-2-Clause option. Retain their notices. No Requests or application updater.
- CPython 3.14.11, PSF and included notices in licenses/Python.txt. Reference Windows SPDX inventory included for provenance. It also lists tools absent from AngelTone. Use inventory.txt and SBOM.json for actual frozen files. CPython source includes embedded HACL* code.
- Tcl/Tk 9.0.5, permissive Tcl/Tk terms. LibTomMath terms in Tcl source. Preserve the extracted notices. libffi 3.4.4 (MIT), zlib-ng 2.2.5 (Python module) and zlib 1.4 (separate DLL, zlib terms), bzip2 1.0.8, Expat 2.11.0 (MIT), mpdecimal 4.0.0 (BSD-style), zstd 1.6.0 (BSD option) and XZ 5.2.5 (liblzma terms). Complete upstream archives include additional tools under separate terms. See their COPYING, COPYRIGHT and LICENSE files.
- OpenSSL 3.5.10, Apache-2.0. libssl and libcrypto are bundled. Apache-2.0 and GPL-2.0-only have incompatible terms for a combined derivative work. Determine whether the runtime components qualify as independent works or secure explicit permission from applicable rights holders. No exception has been assumed. If unresolved, withhold the executable and evaluate a source-only release.
- Microsoft Visual C++ 14 runtime DLLs included with CPython. Microsoft terms in licenses/Python.txt apply separately. Confirm redistribution authority and downstream terms, or require independently installed supported runtimes and retest. No GPL rights to the Microsoft DLLs are asserted.
- PyInstaller 6.22.3 with bootloader exception and community hooks 2026.11 with runtime hook exceptions. The exception does not relicense other dependencies. Source and terms supplied. Build helpers altgraph, pefile and setuptools use MIT terms, pywin32-ctypes uses BSD-3-Clause. Locked versions and license copies accompany the package.
- Npcap is not supplied. Obtain directly from https://npcap.com/. Its free license generally limits an organization to five installations, with application-specific exceptions that should not be presumed for AngelTone. Check https://npcap.com/oem/internal.html and https://npcap.com/oem/redist.html.

## Prior release

The published 0.5.0 executable requires a separate review. The 0.5.1 sources and notices cannot be represented as its corresponding source. Resolve its obligations before changing repository visibility.

References: https://www.apache.org/licenses/GPL-compatibility.html, https://pyinstaller.org/en/stable/license.html, https://docs.python.org/3/license.html, https://www.gnu.org/licenses/old-licenses/gpl-2.0.html.

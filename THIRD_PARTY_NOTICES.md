# Distribution review

Owner review required. GPL-2.0-only is proposed for AngelTone because the executable incorporates Scapy. LICENSE contains the GPL v2 text. No permission is asserted for employer code or third-party art. Confirm rights to the application, name, AngelTone.ico and all bundled assets before distribution.

| Component | Treatment |
| --- | --- |
| Scapy 2.8.0 | GPL-2.0-only. Supply the exact corresponding source, local changes, build scripts and GPL terms with the executable. |
| CustomTkinter 6.0.0 | Wheel LICENSE states MIT, copyright Tom Schimansky. Wheel metadata also references CC0. Preserve the MIT notice and clarify discrepancies before publication. |
| darkdetect 0.8.0 | BSD-3-Clause. Preserve notices. |
| packaging 26.4 | Select BSD-2-Clause under its dual license. |
| CPython 3.12.10 and Tcl/Tk | Preserve Python and Tcl/Tk notices. Review embedded native libraries and runtime redistribution separately. |
| PyInstaller 6.22.3 | GPL with bundling exception. This does not exempt the application from dependency terms. |
| altgraph, pefile, setuptools, pywin32-ctypes and hooks | Build tools. See the locked versions and license copies. |
| Npcap | External prerequisite only. No redistribution permission assumed. |
| Requests | Removed from the build. No updater ships. |

See licenses/ and SBOM.json in the candidate package. Roboto Regular and Medium 2.137 are copyright 2011 Google Inc., Apache License 2.0 (see licenses/packaging-LICENSE.APACHE). Confirm separate asset treatment, OpenSSL 3.0.16, CustomTkinter shape font and stock icon rights, embedded runtime DLL terms and corresponding sources before launch. Do not release an executable alone. Provide source access alongside the binary and retain all notices.

References include [Scapy](https://github.com/secdev/scapy), [PyInstaller](https://pyinstaller.org/en/stable/license.html), [Python](https://docs.python.org/3/license.html), and [Npcap](https://npcap.com/oem/redist.html).

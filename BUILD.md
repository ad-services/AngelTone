# Windows review build

Use a clean checkout of the candidate commit, Git and 64-bit CPython 3.14.11 with Tcl/Tk installed on Windows 11. Reference Windows runtime SHA-256 for python-3.14.11-amd64.zip is 3cc72b5a42e613a1927f9fcf8c595760164fb488ec86db37bda4d6c6f0e75d6e. Do not build over an earlier release.

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.\.venv\Scripts\python.exe package_release.py
```

The script checks installed versions, runs synthetic tests, builds an unsigned executable, compares application bytecode with source, checks metadata and writes a commit-specific release directory. Source archives are checked against sources.lock and native.lock. Set ANGELTONE_NATIVE to the matching native archives and Python SPDX directory for offline builds. To build offline, supply a local wheel directory to pip with --no-index --find-links and set ANGELTONE_SOURCES to a directory containing those source archives.

Inspect the SBOM, source, notices, hashes and build record. Hashes are per build. Byte-identical Windows builds across machines are not guaranteed. Use --smoke-test only with a verified local executable to construct and close the interface without starting discovery.

The manual review workflow is limited to public main and cannot publish a release. Confirm free capacity and policy before dispatch. No GitHub Actions run is needed for local builds. Review rights and verify driver behavior in an authorized lab before tagging.

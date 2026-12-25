# Windows review build

Use a clean checkout of the candidate commit, Git and 64-bit CPython 3.12.10 with Tcl/Tk installed on Windows 11. Use a supported patched runtime for public release after repeating validation. Do not build over an earlier release.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.\.venv\Scripts\python.exe package_release.py
```

The script checks installed versions, runs synthetic tests, builds an unsigned executable, compares application bytecode with source, checks metadata and writes a commit-specific release directory. Source archives are checked against sources.lock. To build offline, supply a local wheel directory to pip with --no-index --find-links and set ANGELTONE_SOURCES to a directory containing those source archives.

Inspect the SBOM, source, notices, hashes and build record. Hashes are per build. Byte-identical Windows builds across machines are not guaranteed. Use --smoke-test only with a verified local executable to construct and close the interface without starting discovery.

The manual review workflow is limited to public main and cannot publish a release. Confirm free capacity and policy before dispatch. No GitHub Actions run is needed for local builds. Review rights and verify driver behavior in an authorized lab before tagging.

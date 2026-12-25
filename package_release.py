"""Create a local review package from a clean Windows checkout. Never publish."""
import hashlib
import json
import marshal
import os
from pathlib import Path
import platform
import re
import shutil
import ssl
import subprocess
import sys
import urllib.request
from importlib import metadata

import pefile
from PyInstaller.archive.readers import CArchiveReader

root = Path(__file__).resolve().parent
os.chdir(root)
python = sys.executable


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    subprocess.run([python, *args], check=True)


require(platform.python_version() == "3.14.11" and sys.prefix != sys.base_prefix
        and platform.machine().upper() == "AMD64", "Use CPython 3.14.11 x64 in a fresh venv")
require(ssl.OPENSSL_VERSION.split()[1] == "3.5.10", "Unexpected OpenSSL runtime")
require(not git("status", "--porcelain"), "Commit reviewed changes locally before packaging")
commit = git("rev-parse", "HEAD")
version = re.search(r'^VERSION = "([0-9.]+)"', Path("main.py").read_text("utf8"), re.M)[1]
require(not git("tag", "-l", "v"+version), "Existing release tag")
out = Path("release") / ("AngelTone-"+version+"-"+commit[:10])
require(not out.exists(), "Use a fresh checkout or preserve the existing output separately")
run("-m", "pip", "check")
run("-m", "unittest", "-q")
components = []
for line in Path("requirements.lock").read_text().splitlines():
    req, checksum = line.split(" --hash=sha256:")
    name, v = req.split("==")
    require(metadata.version(name) == v, "Dependency mismatch: "+name)
    components.append(dict(type="library", name=name, version=v,
                           hashes=[{"alg":"SHA-256", "content":checksum}],
                           purl="pkg:pypi/"+name.replace("_","-")+"@"+v))
os.environ["SOURCE_DATE_EPOCH"] = git("show","-s","--format=%ct","HEAD")
run("-m","PyInstaller","--workpath","build/"+commit[:10],
    "--distpath","dist/"+commit[:10],"AngelTone.spec")
exe = Path("dist")/commit[:10]/"AngelTone.exe"
pe = pefile.PE(str(exe))
fields = pe.FileInfo[0][0].StringTable[0].entries
require(fields[b"ProductVersion"].decode()==version and fields[b"CompanyName"]==b"A&D Services",
        "Executable metadata mismatch")
pe.close()
archive = CArchiveReader(str(exe))
code = compile(Path("main.py").read_bytes(),"main.py","exec")
require(marshal.loads(archive.extract("main"))==code, "Entry point bytecode mismatch")
pyz = archive.open_embedded_archive("PYZ.pyz")
require(pyz.extract("ethernet_state")==compile(Path("ethernet_state.py").read_bytes(),
        "ethernet_state.py","exec"), "Adapter bytecode mismatch")
require(not set(pyz.toc).intersection({"requests","updater_engine","update_manager","version_checker"}),
        "Unexpected updater dependency")
require(b'asInvoker' in exe.read_bytes(), "Review manifest")
out.mkdir(parents=True)
for f in ["LICENSE","THIRD_PARTY_NOTICES.md","README.md","CHANGELOG.md","BUILD.md","SECURITY.md","requirements.lock","native.lock","NETWORK-TEST.md","RELEASE.md",exe]:
    shutil.copy(f,out)
licenses = out/"licenses"
licenses.mkdir()
sources = out/"sources"
sources.mkdir()
subprocess.run(["git","archive","--format=zip","-o",str(sources/"AngelTone-source.zip"),commit],check=True)
for c in components:
    d=metadata.distribution(c["name"])
    for f in d.files:
        if ".dist-info/" in str(f) and f.name.upper().startswith(("LICENSE","COPYING","NOTICE")):
            shutil.copy(d.locate_file(f), licenses/(c["name"]+"-"+f.name))
shutil.copy(Path(sys.base_prefix)/"LICENSE.txt", licenses/"Python.txt")
import tarfile
for name, record in json.loads(Path("native.lock").read_text()).items():
    source = Path(os.environ.get("ANGELTONE_NATIVE", "build/native")) / name
    if source.exists():
        data = source.read_bytes()
    else:
        with urllib.request.urlopen(record["url"], timeout=180) as resp:
            data = resp.read()
    require(digest(data) == record["sha256"], "Native archive mismatch " + name)
    dest = sources / name
    dest.write_bytes(data)
    if name.endswith(".json"):
        continue
    with tarfile.open(dest) as tf:
        for entry in tf:
            if not entry.isfile():
                continue
            rel = entry.name.partition("/")[2]
            if rel.lower() in {"copying", "copyright.txt", "license", "license.txt", "license.terms", "license.md",
                               "libtommath/license", "libtommath/license.txt", "libtommath/unlicense"}:
                (licenses / (name + "-" + Path(rel).name)).write_bytes(tf.extractfile(entry).read())

for row in Path("sources.lock").read_text().splitlines():
    name, sha = row.split()
    target = sources/name
    cached = Path(os.environ.get("ANGELTONE_SOURCES","build/sources"))/name
    package = name.split("-")[0]
    if cached.is_file():
        data=cached.read_bytes()
    else:
        url=f"https://files.pythonhosted.org/packages/source/{package[0]}/{package}/{name}"
        data=urllib.request.urlopen(url,timeout=60).read()
    require(digest(data)==sha, "Source hash mismatch")
    target.write_bytes(data)
inventory=[]
for library in ("libcrypto-3.dll", "libssl-3.dll", "zlib1.dll", "tcl90.dll", "tcl9tk90.dll"):
    require(archive.extract(library) == (Path(sys.base_prefix)/"DLLs"/library).read_bytes(),
            "Native DLL mismatch: " + library)
for name in sorted(archive.toc):
    require(not re.search(r"(?i)(npcap|wpcap\.dll|packet\.dll|\.DS_Store|\.pfx$)", name), "Forbidden payload: "+name)
    data = archive.extract(name)
    inventory.append(digest(data)+"  "+name)
    if name.lower().endswith((".dll",".pyd",".ttf",".otf")):
        item=dict(name=name,type="file",hashes=[{"alg":"SHA-256","content":digest(data)}])
        if name.lower().endswith((".dll",".pyd")):
            lib=pefile.PE(data=data)
            if getattr(lib,"VS_FIXEDFILEINFO",None):
                info=lib.VS_FIXEDFILEINFO[0]
                item["version"]=".".join(str(i) for v in (info.FileVersionMS,info.FileVersionLS)
                                         for i in (v>>16,v&65535))
            lib.close()
        components.append(item)
(out/"inventory.txt").write_text("\n".join(inventory+sorted(pyz.toc))+"\n",encoding="utf8")
(out/"SBOM.json").write_text(json.dumps(dict(bomFormat="CycloneDX",specVersion="1.5",version=1,
    metadata=dict(component=dict(type="application",name="AngelTone",version=version)),
    components=components),indent=2),encoding="utf8")
(out/"BUILD-RECORD.txt").write_text(f"Candidate {version}\nSource {commit}\n{platform.platform()}\nPython {platform.python_version()}\nUnsigned. Owner review required.\n")
(out/"SHA256SUMS.txt").write_text("".join(digest(f.read_bytes())+"  "+f.relative_to(out).as_posix()+"\n"
    for f in sorted(out.rglob("*")) if f.is_file()),encoding="utf8")
print(out,exe.stat().st_size,digest(exe.read_bytes()))

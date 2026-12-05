"""Static ELF inventory for two independent Debian package sets. No guest execution."""
import collections
import hashlib
import json
import pathlib
import re
import subprocess
import tarfile
import tempfile

ROOT = pathlib.Path(".")
MAX_ELF = 512 * 1024 * 1024

def readelf(path, *args):
    p = subprocess.run(["readelf", "-W", *args, str(path)], capture_output=True,
                       text=True, errors="replace", timeout=60, check=True)
    if p.stderr.strip():
        raise ValueError(f"readelf warnings: {p.stderr[:500]}")
    return p.stdout

def parse_versions(text):
    defs, needs = set(), collections.defaultdict(set)
    section, library = "", None
    for line in text.splitlines():
        if line.startswith("Version definition section"):
            section = "defs"
        elif line.startswith("Version needs section"):
            section = "needs"
        elif line.startswith("Version symbols section"):
            section = ""
        if section == "defs":
            m = re.search(r"\bRev:\s+\d+.*\bName:\s+(\S+)", line)
            if m:
                defs.add(m[1])
        elif section == "needs":
            m = re.search(r"\bFile:\s+(\S+)\s+Cnt:", line)
            if m:
                library = m[1]
            m = re.search(r"\bName:\s+(\S+)\s+Flags:", line)
            if m:
                if not library:
                    raise ValueError("Version need has no library")
                needs[library].add(m[1])
    return defs, needs

def audit_tar(tar, arch, source, output):
    machine = 183 if arch == "arm64" else 62
    for entry in tar:
        if not entry.isfile() or entry.size < 20:
            continue
        f = tar.extractfile(entry)
        if f is None:
            raise ValueError("Missing regular file")
        with f:
            header = f.read(20)
            if header[:4] != b"\x7fELF":
                continue
            if (len(header) != 20 or header[4:6] != b"\x02\x01"
                    or int.from_bytes(header[18:20], "little") != machine):
                raise ValueError(f"Unexpected ELF architecture in {source}:{entry.name}")
            if entry.size > MAX_ELF:
                raise ValueError("ELF exceeds size limit")
            # Never use archive entry names as filesystem destinations.
            with tempfile.NamedTemporaryFile() as temp:
                temp.write(header)
                h = hashlib.sha256(header)
                count = len(header)
                while block := f.read(1024 * 1024):
                    count += len(block)
                    if count > entry.size:
                        raise ValueError("File exceeds declared size")
                    h.update(block)
                    temp.write(block)
                if count != entry.size:
                    raise ValueError("Truncated ELF")
                temp.flush()
                dynamic = readelf(temp.name, "-d")
                defs, needs = parse_versions(readelf(temp.name, "-V"))
                soname = re.findall(r"\(SONAME\).*?\[([^\]]+)\]", dynamic)
                needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
                interp = re.findall(r"Requesting program interpreter:\s*([^\]]+)\]", readelf(temp.name, "-l"))
                output.append({"source": source, "path": entry.name,
                               "sha256": h.hexdigest(), "names": sorted(set(soname + [pathlib.PurePosixPath(entry.name).name])),
                               "needed": sorted(set(needed)), "definitions": sorted(defs),
                               "versions": {k: sorted(v) for k, v in needs.items()},
                               "interpreters": interp})

def scan_deb(path, arch, source, out):
    proc = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(path)], stdout=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as t:
            audit_tar(t, arch, source, out)
        # tar may end before the subprocess stream does; drain trailing blocks.
        while proc.stdout.read(1024 * 1024):
            pass
        if proc.wait(timeout=60):
            raise ValueError(f"dpkg-deb failed: {path.name}")
    finally:
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()

def summarize(records):
    providers = collections.defaultdict(list)
    for rec in records:
        for name in rec["names"]:
            providers[name].append(rec)
    missing = set()
    version_gaps = set()
    ambiguous = set()
    glibc = set()
    interp = set()
    for rec in records:
        missing.update(n for n in rec["needed"] if n not in providers)
        interp.update(rec["interpreters"])
        for name, versions in rec["versions"].items():
            wanted = set(versions)
            glibc.update(v for v in wanted if re.fullmatch(r"GLIBC_\d+(?:\.\d+)+", v))
            options = providers.get(name, [])
            if not any(wanted <= set(p["definitions"]) for p in options):
                for v in wanted:
                    if not any(v in p["definitions"] for p in options):
                        version_gaps.add((name, v))
                if options and all(any(v in p["definitions"] for p in options) for v in wanted):
                    version_gaps.add((name, "no single provider covers required version set"))
            if len({p["sha256"] for p in options}) > 1:
                ambiguous.add(name)
    return {
        "elf_files": len(records), "missing_names": sorted(missing),
        "missing_version_definitions": sorted(version_gaps),
        "ambiguous_provider_names": sorted(ambiguous),
        "maximum_numeric_glibc_requirement": max(glibc, key=lambda v: tuple(map(int, v[6:].split("."))), default=None),
        "interpreter_declarations": sorted(interp),
        "interpreter_basenames_missing": sorted(p for p in interp if pathlib.PurePosixPath(p).name not in providers),
    }

def main():
    candidate = ROOT / "original"
    manifest = json.loads((candidate / "candidate-manifest.json").read_text())
    components = manifest["components"]
    if len(components) != 204 or manifest["wine_version"] != "11.0":
        raise ValueError("Unexpected original component manifest")
    seen = set()
    for c in components:
        rel = pathlib.PurePosixPath(c["path"])
        if rel.is_absolute() or ".." in rel.parts or str(rel) in seen:
            raise ValueError("Invalid component path")
        seen.add(str(rel))
        p = candidate / rel
        if not p.is_file() or p.stat().st_size != c["size"]:
            raise ValueError(f"Original component size mismatch: {rel}")
        with p.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != c["sha256"]:
                raise ValueError(f"Original component hash mismatch: {rel}")
    report = {"scope": "Static names and version definitions only; no actual loading, relocation, path resolution or Android execution.", "architectures": {}}
    for arch, expected_count in (("arm64", 93), ("amd64", 95)):
        orig, extra = [], []
        existing = sorted((candidate / "libraries" / arch / "debs").glob("*.deb"))
        added = sorted((ROOT / "supplements" / arch / "debs").glob("*.deb"))
        if len(existing) != expected_count or not added:
            raise ValueError("Package inventory count mismatch")
        for p in existing:
            scan_deb(p, arch, f"original/{p.name}", orig)
        if arch == "amd64":
            with tarfile.open(candidate / "wine/wine-bookworm.tar.gz", "r|gz") as tar:
                audit_tar(tar, arch, "wine11", orig)
        for p in added:
            scan_deb(p, arch, f"supplement/{p.name}", extra)
        report["architectures"][arch] = {
            "original": summarize(orig), "supplement_elf_files": len(extra),
            "supplement_packages": len(added), "combined": summarize(orig + extra),
            "files": orig + extra,
        }
    out = ROOT / "review"
    out.mkdir(exist_ok=True)
    (out / "elf-audit.json").write_text(json.dumps(report, indent=2) + "\n")
    concise = {a: {k: v for k, v in data.items() if k != "files"}
               for a, data in report["architectures"].items()}
    summary = json.dumps(concise, indent=2)
    (out / "summary.json").write_text(summary + "\n")
    print(summary)
    print("PLAYFORGE_WINE11_BASE_STATIC_REVIEW_OK (analysis completed, not runtime approval)")

if __name__ == "__main__":
    main()

"""Volatility3 wrapper. Runs plugins via the `vol` CLI and returns parsed JSON.

Windows images get the windows.* plugins; when no Windows kernel is found the
linux.* set is tried, and its rows are renamed to the Windows column names so every
later stage reads one shape. If Volatility3 is not installed, or the dump is neither,
each plugin is reported as skipped and the rest of the pipeline still
runs (crypto and credential scans work on raw bytes).
"""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from .process_checks import (
    CMDLINE_RE,
    LINUX_TMP_RE,
    LINUX_USER_DIRS_RE,
    USER_DIRS_RE,
    imitated_tool,
    suspicious_processes,
)

__all__ = [
    "LINUX_COLUMNS",
    "MAX_KEYSCAN",
    "PLUGINS",
    "PLUGINS_LINUX",
    "PLUGIN_TIMEOUT",
    "RANSOM_NAMES",
    "ROOT",
    "SYMBOLS",
    "TIMEOUT",
    "detect_os",
    "dump_process",
    "extract",
    "imitated_tool",
    "keyscan_targets",
    "run_plugin",
    "suspicious_processes",
    "venv_python",
]

# (label, plugin names to try in order, extra args). Newer vol3 releases moved
# some plugins under windows.malware.*, so we fall back between names.
PLUGINS = [
    ("processes", ["windows.pslist"], []),
    ("cmdlines", ["windows.cmdline"], []),
    # netscan pool-scans and finds nothing on Windows 11 24H2; netstat walks the
    # tcpip lists and still works, so it is tried when netscan comes back empty
    ("network", ["windows.netscan", "windows.netstat"], []),
    ("injected", ["windows.malware.malfind", "windows.malfind"], ["--dump"]),
    ("usb", ["windows.registry.printkey"], ["--key", r"ControlSet001\Enum\USBSTOR"]),
]
# Linux: the same five questions. Rows are renamed by LINUX_COLUMNS below.
PLUGINS_LINUX = [
    ("processes", ["linux.pslist"], []),
    ("cmdlines", ["linux.psaux"], []),
    ("network", ["linux.sockstat"], []),
    ("injected", ["linux.malware.malfind", "linux.malfind"], ["--dump-regions"]),
    ("bash", ["linux.bash"], []),
]
LINUX_COLUMNS = {
    "COMM": "ImageFileName",
    "ARGS": "Args",
    "Destination Addr": "ForeignAddr",
    "Source Addr": "LocalAddr",
    "Process Name": "Owner",
}
TIMEOUT = 1800
# linux.sockstat walks every open file of every task and ran past 30 minutes on a 4 GB
# desktop image with Firefox open; give up sooner and report the network table as skipped
# windows.memmap --dump on one big process (a browser installer on the 4 GB Ramnit image)
# can run for the full half hour; key recovery skips that process and moves on instead
PLUGIN_TIMEOUT = {"linux.sockstat": 600, "windows.memmap": 600}
# Offline symbol tables (ISF JSON) for networks that block the Microsoft symbol
# server, e.g. JPCERTCC/Windows-Symbol-Tables. Point this at the folder.
ROOT = Path(__file__).resolve().parents[1]
# A Linux image needs the ISF of its exact kernel; unzip it into <project>/symbols/linux/
SYMBOLS = os.environ.get("TRIAGEGUARD_VOL_SYMBOLS") or (str(ROOT / "symbols") if (ROOT / "symbols").is_dir() else None)


def venv_python():
    """The project's own venv interpreter if there is one, else the running one.
    Lets the dashboard run the pipeline with the right packages even when it was
    started from a plain `python` without activating the venv."""
    for rel in (".venv/Scripts/python.exe", ".venv/bin/python", "venv/Scripts/python.exe", "venv/bin/python"):
        if (ROOT / rel).is_file():
            return str(ROOT / rel)
    return sys.executable


def _vol():
    # also look next to the running interpreter and in the project venv, so it works without activating
    dirs = [str(Path(sys.executable).parent), str(Path(venv_python()).parent)]
    for d in [None, *dirs]:
        for name in ("vol", "vol3"):
            found = shutil.which(name, path=d) if d else shutil.which(name)
            if found:
                return found
    return None


def _run(cmd, limit):
    """subprocess.run with a timeout that also works on Windows. There vol.exe is a pip
    launcher that starts python.exe as a child; run() kills only the launcher, the child
    keeps the output pipes open and run() then waits on them forever. Kill the whole tree."""
    kw = {} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)
    try:
        out, err = proc.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def _cache_file(dump, plugin, extra):
    """Where a plugin's output for this exact image is kept: next to the image, named by its
    size and modification time, so a re-run after a code change skips Volatility."""
    p = Path(dump)
    st = p.stat()
    tag = re.sub(r"[^\w.-]+", "_", " ".join([plugin, *extra]))
    return p.parent / ".triageguard_cache" / f"{p.name}.{st.st_size}.{int(st.st_mtime)}" / f"{tag}.json"


def run_plugin(dump, plugin, extra=(), outdir=None):
    # every plugin's output is cached next to the image, except whole-process dumps (--pid):
    # those are hundreds of MB each and cheap to redo for the few processes that need them.
    # Files a plugin writes (malfind --dump-regions) are cached too and copied back on a hit.
    cache = None
    if "--pid" not in extra and os.environ.get("TRIAGEGUARD_NO_CACHE") != "1":
        try:
            cache = _cache_file(dump, plugin, extra)
            if cache.is_file():
                rows = json.loads(cache.read_text(encoding="utf-8"))
                if isinstance(rows, dict) and "__failed__" in rows:
                    # a plugin that timed out once times out again; -Fresh / TRIAGEGUARD_NO_CACHE=1 retries it
                    raise RuntimeError(rows["__failed__"] + " (cached; run with -Fresh to try again)")
                files = cache.with_suffix(".files")
                if outdir and files.is_dir():
                    Path(outdir).mkdir(parents=True, exist_ok=True)
                    for f in files.iterdir():
                        if not (Path(outdir) / f.name).exists():
                            shutil.copy2(f, Path(outdir) / f.name)
                return rows
        except OSError:
            cache = None
    before = set(Path(outdir).iterdir()) if outdir and Path(outdir).is_dir() else set()
    cmd = [_vol(), "-q", "-r", "json", "-f", str(dump)]
    if SYMBOLS:
        cmd += ["-s", SYMBOLS]
    if outdir:
        cmd += ["-o", str(outdir)]
    cmd += [plugin, *extra]
    limit = PLUGIN_TIMEOUT.get(plugin, TIMEOUT)
    try:
        proc = _run(cmd, limit)
    except subprocess.TimeoutExpired:
        msg = f"{plugin} timed out after {limit // 60} minutes"
        if cache:
            try:
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(json.dumps({"__failed__": msg}), encoding="utf-8")
            except OSError:
                pass
        raise RuntimeError(msg) from None
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f"exit {proc.returncode}")
    rows = json.loads(proc.stdout or "[]")
    if cache:
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            if outdir and Path(outdir).is_dir():
                files = cache.with_suffix(".files")
                files.mkdir(exist_ok=True)
                for f in set(Path(outdir).iterdir()) - before:
                    if f.is_file():
                        shutil.copy2(f, files / f.name)
            cache.write_text(proc.stdout or "[]", encoding="utf-8")  # last, so a half-written cache is never used
        except OSError:
            pass
    return rows


def _linux_rows(rows):
    if not isinstance(rows, list):
        return rows
    out = []
    for r in rows:
        r = {LINUX_COLUMNS.get(k, k): v for k, v in r.items()} if isinstance(r, dict) else r
        if isinstance(r, dict) and "COMM" not in r and "ImageFileName" in r and "Process" not in r:
            r["Process"] = r["ImageFileName"]
        out.append(r)
    return out


def detect_os(dump):
    """'windows', 'linux' or None, by which kernel Volatility can find."""
    for os_name, plugin in (("windows", "windows.info"), ("linux", "linux.pslist")):
        try:
            run_plugin(dump, plugin)
            return os_name
        except Exception:
            continue
    return None


def extract(dump, outdir):
    """Run all plugins. Returns {label: rows or {"skipped": reason}} and dumped region
    files; results["_os"] says which plugin set ran."""
    results, dumped = {}, []
    if not _vol():
        return {label: {"skipped": "volatility3 not installed"} for label, _, _ in PLUGINS}, dumped
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    print("      detecting the operating system ...", flush=True)
    os_name = detect_os(dump)
    if os_name is None:
        reason = (
            "no Windows or Linux kernel found (not a supported image, or symbols missing: Windows symbols "
            "download automatically, a Linux image needs its kernel's ISF in symbols/linux/)"
        )
        return {lbl: {"skipped": reason} for lbl, _, _ in PLUGINS}, dumped
    results["_os"] = os_name
    for label, names, extra in PLUGINS if os_name == "windows" else PLUGINS_LINUX:
        err = None
        for name in names:
            start = time.time()
            print(f"      {name} ...", end=" ", flush=True)  # a 4 GB image can sit in one plugin for minutes
            try:
                results[label] = run_plugin(
                    dump, name, extra, outdir if any(e.startswith("--dump") for e in extra) else None
                )
                print(f"{time.time() - start:.0f}s", flush=True)
                if results[label] or label != "network":
                    break
            except Exception as e:  # wrong plugin name, unsupported OS profile, timeout...
                print(f"failed after {time.time() - start:.0f}s", flush=True)
                err = str(e)
        else:
            if not isinstance(results.get(label), list):  # keep an empty-but-valid result
                results[label] = {"skipped": err}
    if os_name == "linux":
        for label in results:
            if label != "_os":
                results[label] = _linux_rows(results[label])
    # malfind --dump (Linux: --dump-regions) writes one .dmp per injected region; these go to
    # crypto/static analysis. Without -o, Volatility writes them into the current folder.
    dumped = sorted(outdir.glob("*.dmp"))
    return results, dumped


# Ransomware that keeps its RSA key pair in process memory; its processes get a full
# memory dump so leftover primes can be searched (see crypto/key_recovery.py)
RANSOM_NAMES = re.compile(r"tasksche|wanadecrypt|wannacry|wcry|mssecsvc|@please_read|decryptor", re.I)
MAX_KEYSCAN = 4


def keyscan_targets(results):
    """PIDs worth a full process dump for key recovery: ransomware names, ransom-like
    command lines and programs started from user folders, at most MAX_KEYSCAN."""
    pids = {}
    for p in results.get("processes") or []:
        if isinstance(p, dict) and (
            RANSOM_NAMES.search(str(p.get("ImageFileName", "")))
            or (results.get("_os") == "linux" and imitated_tool(str(p.get("ImageFileName", ""))))
        ):
            pids[p.get("PID")] = str(p.get("ImageFileName"))
    for r in results.get("cmdlines") or []:
        if not isinstance(r, dict):
            continue
        args = str(r.get("Args") or "")
        if (
            CMDLINE_RE.search(args)
            or RANSOM_NAMES.search(args)
            or USER_DIRS_RE.search(args.split('" ')[0])
            or LINUX_TMP_RE.search(args.split(" ")[0])
            or LINUX_USER_DIRS_RE.search(args.split(" ")[0])
            or (args.startswith("./") and results.get("_os") == "linux")
        ):
            pids.setdefault(r.get("PID"), str(r.get("Process")))
    return list(pids.items())[:MAX_KEYSCAN]


def dump_process(dump, pid, outdir, os_name="windows"):
    """Write the whole address space of one process to pid.<pid>.dmp; returns the file or None.
    Windows: windows.memmap --dump. Linux: linux.proc.Maps --dump writes one file per
    mapping, joined here in address order."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    plugin = "linux.proc.Maps" if os_name == "linux" else "windows.memmap"
    # Volatility never overwrites: with an old pid.<pid>.dmp present it writes pid.<pid>-1.dmp
    # and the old (possibly half-written) file would be the one read
    for old in outdir.glob(f"pid.{pid}[.-]*"):
        old.unlink(missing_ok=True)
    try:
        run_plugin(dump, plugin, ["--pid", str(pid), "--dump"], outdir)
    except Exception:
        for part in outdir.glob(f"pid.{pid}.*"):  # a half-written dump from a timed-out run
            part.unlink(missing_ok=True)
        return None
    if os_name == "linux":
        parts = sorted(
            outdir.glob(f"pid.{pid}.vma.*.dmp"), key=lambda f: int(f.name.split(".vma.")[1].split("-")[0], 16)
        )
        if not parts:
            return None
        whole = outdir / f"pid.{pid}.dmp"
        with open(whole, "wb") as out:
            for part in parts:
                out.write(part.read_bytes())
                part.unlink()
        return whole
    files = sorted(outdir.glob(f"pid.{pid}.dmp"))
    return files[0] if files else None

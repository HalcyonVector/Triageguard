"""Rules that mark a process in a memory dump as suspicious."""

import re

# Processes that legitimately JIT code into private RWX memory (Defender's
# emulator, browser JS engines), a well-known malfind false positive
JIT_PROCESSES = {
    "msmpeng.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "chrome.exe",
    "firefox.exe",
    "mpdefendercoreservice.exe",
    # JavaScript (Chakra) and .NET hosts: their JIT writes code into RWX pages by design. Each of
    # these was flagged on several unrelated images, including ones with no malware in them
    "smartscreen.exe",
    "searchapp.exe",
    "wwahost.exe",
    "servermanager.exe",
    "emet_agent.exe",
}
# Windows keeps 14 characters of a process name ("smartscreen.ex"), so names are compared
# cut to that length; that also covers .NET services such as Microsoft.ActiveDirectory.WebServices
JIT_PREFIXES = tuple({j[:14] for j in JIT_PROCESSES} | {"microsoft.acti"})
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe"}
SHELL_PARENTS = {
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "windowsterminal.exe",
    "wt.exe",
}
LINUX_JIT = {"java", "node", "chrome", "firefox", "dotnet", "qemu-system-x86", "Xorg", "gnome-shell"}
# Firefox content processes rename themselves, and the GNOME desktop runs its JavaScript in
# gjs (SpiderMonkey); Linux cuts names to 15 characters, so these match as prefixes
LINUX_JIT_PREFIXES = (
    "Isolated Web Co",
    "Isolated Servic",
    "Web Content",
    "WebExtensions",
    "Privileged Cont",
    "RDD Process",
    "Socket Process",
    "Utility Process",
    "Forked Child",
    "gjs",
    "gnome-terminal",
    "chromium",
    "thunderbird",
)
# libffi (3.4+, x86-64 with CET) builds each closure as "endbr64; lea -11(%rip),%r10;
# jmp *7(%rip)" in an RWX page. Python's ctypes and cffi use it, so any Python program with a
# C callback (unattended-upgrades on every Ubuntu install) has one. Injected code never
# needs this exact stub, and it only jumps to a pointer stored beside it.
LIBFFI_TRAMPOLINE = bytes.fromhex("f30f1efa4c8d15f5ffffffff2507000000")
# An NT heap segment starts with a HEAP header whose Signature (offset 8) is 0xEEFFEEFF.
# XP created the CSRSS shared heap and some winlogon heaps executable, so malfind lists
# them in every XP image; it is heap data, not code.
NT_HEAP_SIGNATURE = b"\xff\xee\xff\xee"
# C++ bridge call thunks (OpenOffice's UNO bridge and similar): a vtable of pointers followed
# by 16-byte stubs "mov eax, slot; mov edx, offset; jmp dispatcher", generated at run time
THUNK_RE = re.compile(rb"\xb8.{4}\xba.{4}\xe9", re.S)
LINUX_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "busybox"}
# a shell whose parent is a network service is the classic web shell or exploited daemon
SERVICE_PARENTS = {
    "apache2",
    "httpd",
    "nginx",
    "php-fpm",
    "php",
    "mysqld",
    "postgres",
    "java",
    "tomcat",
    "node",
    "python3",
    "perl",
}
# a shell whose parent is netcat or socat is a reverse or bind shell
NETCAT_NAMES = {"nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat"}
# turning a raw reverse shell into a full terminal, the step right after getting one
PTY_RE = re.compile(r"pty\.spawn|script\s+-q\S*\s+/dev/null|socat\s.*\bpty\b|stty\s+raw\s+-echo")
LINUX_TMP_RE = re.compile(r"^(?:\S*/)?(?:/tmp|/dev/shm|/var/tmp|/run/user/\d+)/")
LINUX_USER_DIRS_RE = re.compile(r"^(?:/home/[^/]+|/root|~)/(?:Downloads|Desktop)/")
# programs malware likes to impersonate with a one-letter change ("nettstat", "sshd-", "kworkerr")
SYSTEM_TOOLS = {
    "netstat",
    "sshd",
    "cron",
    "crond",
    "systemd",
    "rsyslogd",
    "syslogd",
    "dbus-daemon",
    "kworker",
    "kthreadd",
    "ksoftirqd",
    "agetty",
    "udevd",
    "auditd",
    "polkitd",
    "ifconfig",
    "iptables",
    "lsof",
    "ps",
    "top",
    "htop",
    "sudo",
    "passwd",
    "login",
    "bash",
    "dash",
    "python3",
    "perl",
    "apache2",
    "nginx",
    "httpd",
    "mysqld",
    "postgres",
    "dockerd",
    "containerd",
    "snapd",
    "NetworkManager",
    "gnome-shell",
    "Xorg",
    "pulseaudio",
    "pipewire",
    "firefox",
    "chrome",
    "atd",
    "anacron",
    "smbd",
    "named",
    "dhclient",
}
CRON_NAMES = {"cron", "crond", "CRON", "anacron", "atd"}


def _one_edit(a, b):
    """True if a and b differ by exactly one inserted, deleted, replaced or swapped character."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (
            len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
        )
    short, long_ = sorted((a, b), key=len)
    return any(long_[:i] + long_[i + 1 :] == short for i in range(len(long_)))


def imitated_tool(name):
    """The system program a process name imitates, or None. Short names are skipped: "ps"
    and "ls" are one edit away from far too many real programs."""
    from .campaign import _known  # stock Linux names: kauditd, ibus-daemon and snap are real, not imitations

    n = name.strip()
    if len(n) < 4 or n in SYSTEM_TOOLS or _known(n):
        return None
    # "python" next to "python3" (or "perl5" next to "perl") is a version suffix, not a disguise
    return next(
        (
            t
            for t in sorted(SYSTEM_TOOLS)
            if len(t) >= 4 and _one_edit(n, t) and n.rstrip("0123456789.") != t.rstrip("0123456789.")
        ),
        None,
    )


BASH_RE = re.compile(
    r"(curl|wget)[^|;]*\|\s*(ba)?sh|base64\s+-d[^|;]*\|\s*(ba)?sh|nc(at)?\s.*-e\s|/dev/tcp/|chmod\s+\+x\s+/(tmp|dev/shm)|"
    r"openssl\s+enc|gpg\s+(-c|--symmetric)|shred\s|history\s+-c|crontab\s|"
    # running a binary the user just downloaded, as root (no package manager vouches for it)
    r"sudo\s+(?:-\S+\s+)*\./\S+|chmod\s+\S+\s+\S*\.(?:elf|bin|run)\b",
    re.I,
)
CMDLINE_RE = re.compile(
    r"encrypt|decrypt|ransom|\.locked|vssadmin|shadowcopy|bcdedit|wbadmin|cipher(\.exe)?\s+/w", re.I
)
USER_DIRS_RE = re.compile(r"\\Users\\[^\\]+\\(Desktop|Downloads|AppData\\Local\\Temp)\\", re.I)


def _hex(v):
    return hex(v) if isinstance(v, int) else str(v)


def _region_head(row):
    return bytes.fromhex("".join(str(row.get("Hexdump", "")).split()[:64]) or "")


def suspicious_processes(results):
    """Heuristics over pslist, cmdline and malfind output. Returns flags with a severity."""
    procs = results.get("processes")
    injected = results.get("injected")
    cmdlines = results.get("cmdlines")
    flags = []
    if isinstance(injected, list):
        parsed = []
        for row in injected:
            try:
                head = _region_head(row)
            except ValueError:
                head = b""
            parsed.append((row, head))
        # the same code in several unrelated processes is a system-wide component
        # (security product, hooking engine), not an injection aimed at one process
        pids_by_head = {}
        for row, head in parsed:
            if head[:16].strip(b"\x00"):
                pids_by_head.setdefault(head[:32], set()).add(row.get("PID"))
        by_pid = {}
        for row, head in parsed:
            name = str(row.get("Process"))
            if head.startswith(b"MZ"):
                sev, why = "critical", "contains a PE header (MZ), likely injected DLL/EXE"
            elif head.startswith(b"\x7fELF"):
                sev, why = "critical", "contains an ELF header, likely a loaded-from-memory binary"
            elif head[8:12] == NT_HEAP_SIGNATURE:
                sev, why = "low", "Windows heap segment (HEAP signature 0xEEFFEEFF), heap data rather than code"
            elif len(THUNK_RE.findall(head)) >= 2:
                sev, why = "low", "run-time call thunks (mov eax/mov edx/jmp to one dispatcher), a C++ bridge vtable"
            elif LIBFFI_TRAMPOLINE in head:
                sev, why = "low", "libffi closure trampolines (Python ctypes/cffi callbacks), RWX by design"
            elif (
                name.lower() in JIT_PROCESSES
                or name.lower().startswith(JIT_PREFIXES)
                or name in LINUX_JIT
                or name.startswith(LINUX_JIT_PREFIXES)
            ):
                sev, why = "low", "known JIT process, RWX private memory is expected"
            elif not head[:16].strip(b"\x00"):
                # shellcode starts executing at the region base; a zeroed head is a data/thunk block
                sev, why = "low", "region starts with zero bytes, no code at the region base"
            elif len(pids_by_head.get(head[:32], ())) >= 3:
                sev, why = (
                    "medium",
                    f"identical code in {len(pids_by_head[head[:32]])} processes, likely a system-wide hook",
                )
            else:
                sev, why = "high", "executable private memory with code unique to this process"
            entry = by_pid.setdefault((row.get("PID"), name), {"regions": [], "sev": [], "why": {}})
            entry["regions"].append(f"{_hex(row.get('Start VPN', row.get('Start')))} {row.get('Protection')}")
            entry["sev"].append(sev)
            entry["why"][why] = entry["why"].get(why, 0) + 1
        order = ["info", "low", "medium", "high", "critical"]
        for (pid, name), e in by_pid.items():
            sev = max(e["sev"], key=order.index)
            why = "; ".join(f"{n} x {w}" for w, n in e["why"].items())
            flags.append(
                {
                    "pid": pid,
                    "process": name,
                    "severity": sev,
                    "regions": e["regions"],
                    "reason": f"{len(e['regions'])} RWX/injected region(s): {why}",
                }
            )
    if isinstance(procs, list):
        lsass = [p for p in procs if str(p.get("ImageFileName", "")).lower() == "lsass.exe"]
        if len(lsass) > 1:
            for p in lsass:
                flags.append(
                    {
                        "pid": p.get("PID"),
                        "process": "lsass.exe",
                        "severity": "high",
                        "reason": "more than one lsass.exe",
                    }
                )
    if isinstance(procs, list):
        names = {p.get("PID"): str(p.get("ImageFileName", "")).lower() for p in procs}
        for p in procs:
            if str(p.get("ImageFileName", "")).lower() in SHELLS:
                parent = names.get(p.get("PPID"))
                if parent and parent not in SHELL_PARENTS:
                    flags.append(
                        {
                            "pid": p.get("PID"),
                            "process": p.get("ImageFileName"),
                            "severity": "medium",
                            "reason": f"shell started by {parent} (PID {p.get('PPID')}), not by a user session or another shell",
                        }
                    )
    if isinstance(procs, list) and results.get("_os") == "linux":
        names = {p.get("PID"): str(p.get("ImageFileName", "")) for p in procs}
        for p in procs:
            parent = names.get(p.get("PPID"), "")
            if str(p.get("ImageFileName", "")) in LINUX_SHELLS and parent in SERVICE_PARENTS:
                flags.append(
                    {
                        "pid": p.get("PID"),
                        "process": p.get("ImageFileName"),
                        "severity": "high",
                        "reason": f"shell started by the network service {parent} (PID {p.get('PPID')}), likely a web shell or exploited daemon",
                    }
                )
            elif str(p.get("ImageFileName", "")) in LINUX_SHELLS and parent in NETCAT_NAMES:
                flags.append(
                    {
                        "pid": p.get("PID"),
                        "process": p.get("ImageFileName"),
                        "severity": "high",
                        "reason": f"shell started by {parent} (PID {p.get('PPID')}): a reverse or bind shell",
                    }
                )
    if isinstance(procs, list) and results.get("_os") == "linux":
        by_pid = {p.get("PID"): p for p in procs if isinstance(p, dict)}
        for p in procs:
            name = str(p.get("ImageFileName", ""))
            if tool := imitated_tool(name):
                flags.append(
                    {
                        "pid": p.get("PID"),
                        "process": name,
                        "severity": "high",
                        "reason": f"name '{name}' imitates the system program '{tool}' (one letter different)",
                    }
                )
            # walk up a few parents: cron -> sh -c -> program
            chain, q = [], by_pid.get(p.get("PPID"))
            while q is not None and len(chain) < 3:
                chain.append(str(q.get("ImageFileName", "")))
                q = by_pid.get(q.get("PPID")) if q.get("PPID") != q.get("PID") else None
            if name not in LINUX_SHELLS and name not in CRON_NAMES and any(c in CRON_NAMES for c in chain):
                flags.append(
                    {
                        "pid": p.get("PID"),
                        "process": name,
                        "severity": "medium",
                        "reason": f"started by cron ({' <- '.join([name, *chain])}): a scheduled job, a common way to keep malware running",
                    }
                )
    for r in results.get("bash") if isinstance(results.get("bash"), list) else []:
        cmd = str(r.get("Command") or "")
        if m := BASH_RE.search(cmd):
            flags.append(
                {
                    "pid": r.get("PID"),
                    "process": r.get("Process"),
                    "severity": "medium",
                    "cmdline": cmd[:500],
                    "reason": f"bash history: '{m.group(0).strip()}' in {cmd[:200]}",
                }
            )
    if isinstance(cmdlines, list):
        for r in cmdlines:
            args = str(r.get("Args") or "")
            if m := PTY_RE.search(args):
                flags.append(
                    {
                        "pid": r.get("PID"),
                        "process": r.get("Process"),
                        "severity": "high",
                        "cmdline": args[:500],
                        "reason": f"upgrades a reverse shell to a full terminal ('{m.group(0)}'): {args[:200]}",
                    }
                )
            elif m := CMDLINE_RE.search(args):
                flags.append(
                    {
                        "pid": r.get("PID"),
                        "process": r.get("Process"),
                        "severity": "medium",
                        "cmdline": args[:500],
                        "reason": f"command line mentions '{m.group(0)}': {args[:200]}",
                    }
                )
            elif args.startswith("./") or re.match(r"sudo\s+(?:-\S+\s+)*\./", args):
                flags.append(
                    {
                        "pid": r.get("PID"),
                        "process": r.get("Process"),
                        "severity": "medium",
                        "cmdline": args[:500],
                        "reason": f"runs a program from the current folder{' as root through sudo' if args.startswith('sudo') else ''}"
                        f", not an installed one: {args[:200]}",
                    }
                )
            elif LINUX_TMP_RE.search(args.split(" ")[0]):
                flags.append(
                    {
                        "pid": r.get("PID"),
                        "process": r.get("Process"),
                        "severity": "medium",
                        "cmdline": args[:500],
                        "reason": f"runs from a world-writable temp folder: {args[:200]}",
                    }
                )
            elif USER_DIRS_RE.search(args.split('" ')[0]) or LINUX_USER_DIRS_RE.search(args.split(" ")[0]):
                flags.append(
                    {
                        "pid": r.get("PID"),
                        "process": r.get("Process"),
                        "severity": "low",
                        "cmdline": args[:500],
                        "reason": f"runs from a user-writable folder: {args[:200]}",
                    }
                )
    return flags

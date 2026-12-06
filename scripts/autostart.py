"""Start PulseCheck at login (no administrator rights needed). Usage:
  python autostart.py install server|agent      python autostart.py uninstall server|agent      add --print to only show what would run
It runs at *user login* on purpose: the NAS share must be mounted by that user for file tests to work."""
import os, plistlib, subprocess, sys
from pathlib import Path

def label(kind): return f"com.pulsecheck.{kind}"
def entry(kind, root):
    root = Path(root); win = os.name == "nt"
    py = root / (".venv/Scripts/python.exe" if win else ".venv/bin/python"); py = py if py.exists() else Path(sys.executable)
    script = root / ("server/run.py" if kind == "server" else "agent.py")
    return [str(py), str(script)]

def plist_xml(kind, root):
    log = Path(root) / ("data/logs" if kind == "server" else "") / f"{kind}-autostart.log"
    return plistlib.dumps(dict(Label=label(kind), ProgramArguments=entry(kind, root), WorkingDirectory=str(root), RunAtLoad=True, KeepAlive=True,
                               ThrottleInterval=30, StandardOutPath=str(log), StandardErrorPath=str(log))).decode()

def schtasks_create(kind, root):
    start = Path(root) / ("scripts/start_server.bat" if kind == "server" else "start_agent.bat")
    return ["schtasks", "/Create", "/F", "/TN", label(kind), "/SC", "ONLOGON", "/RL", "LIMITED", "/TR", f'"{start}"']

def commands(action, kind, root, system=None, uid=None):
    """Returns (files_to_write {path: text}, commands [[...]]) for the platform. Pure, so it can be tested."""
    system = system or sys.platform
    if system == "win32":
        return {}, ([schtasks_create(kind, root), ["schtasks", "/Run", "/TN", label(kind)]] if action == "install" else [["schtasks", "/Delete", "/F", "/TN", label(kind)]])
    if system == "darwin":
        plist = Path.home() / "Library/LaunchAgents" / f"{label(kind)}.plist"; uid = uid if uid is not None else os.getuid()
        if action == "install": return {str(plist): plist_xml(kind, root)}, [["launchctl", "bootout", f"gui/{uid}/{label(kind)}"], ["launchctl", "bootstrap", f"gui/{uid}", str(plist)]]
        return {}, [["launchctl", "bootout", f"gui/{uid}/{label(kind)}"], ["rm", "-f", str(plist)]]
    raise SystemExit("Autostart helper supports Windows and macOS. On Linux use a systemd user service running the same command.")

def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 2 or args[0] not in ("install", "uninstall") or args[1] not in ("server", "agent"): raise SystemExit(__doc__)
    action, kind = args; root = Path(__file__).resolve().parent.parent if kind == "server" and (Path(__file__).parent.name == "scripts") else Path(__file__).resolve().parent
    files, cmds = commands(action, kind, root)
    for path, text in files.items():
        if "--print" in argv: print(f"--- {path}\n{text}")
        else: Path(path).parent.mkdir(parents=True, exist_ok=True); Path(path).write_text(text)
    for c in cmds:
        if "--print" in argv: print(" ".join(c)); continue
        r = subprocess.run(c, capture_output=True, text=True)
        if r.returncode and not (c[1] == "bootout"): print(f"WARNING: {' '.join(c)} -> {r.stderr.strip() or r.stdout.strip()}")
    print(f"{action}ed autostart for PulseCheck {kind}." if "--print" not in argv else "(dry run)")

if __name__ == "__main__": main(sys.argv[1:])

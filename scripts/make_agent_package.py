"""Builds dist/pulsecheck-agent.zip from the server's .env: workstation address, enroll key and certificate are
filled in automatically. Copy the zip to a workstation, unzip, run start_agent. Usage: python scripts/make_agent_package.py"""
import shutil, socket, sys, zipfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def build(env_path=None, out_dir=None, role="workstation", name=None):
    from dotenv import dotenv_values
    env = dotenv_values(env_path or ROOT / ".env")
    url = (env.get("PULSECHECK_PUBLIC_URL") or "").strip() or f"https://{socket.gethostname()}:{env.get('PULSECHECK_PORT') or '8443'}"
    key = (env.get("PULSECHECK_ENROLL_KEY") or "").strip()
    if not key: raise SystemExit("PULSECHECK_ENROLL_KEY is empty in .env")
    out = Path(out_dir or ROOT / "dist"); pkg = out / "pulsecheck-agent"
    shutil.rmtree(pkg, ignore_errors=True); (pkg / "diagnostics").mkdir(parents=True)
    shutil.copy(ROOT / "agent" / "agent.py", pkg)
    for f in (ROOT / "agent" / "diagnostics").glob("*.py"): shutil.copy(f, pkg / "diagnostics")
    (pkg / "requirements-agent.txt").write_text("psutil>=5.9\nrequests>=2.31\npython-dotenv>=1.0\n")
    cert = Path(env.get("PULSECHECK_TLS_CERT") or ""); cert = cert if cert.is_absolute() else ROOT / cert
    has_cert = bool(env.get("PULSECHECK_TLS_CERT")) and cert.is_file()
    if has_cert: shutil.copy(cert, pkg / "server.crt")
    (pkg / "agent.env").write_text(f"PULSECHECK_SERVER={url}\nPULSECHECK_ENROLL_KEY={key}\n" + ("PULSECHECK_CA_BUNDLE=./server.crt\n" if has_cert else "")
        + f"PULSECHECK_ROLE={role}\n" + (f"PULSECHECK_NAME={name}\n" if name else "") + "# Optional local-only credentials for authenticated Blaze checks:\n# BLAZE_USERNAME=\n# BLAZE_PASSWORD=\n# BLAZE_TOKEN=\n")
    (pkg / "start_agent.bat").write_text('@echo off\ncd /d "%~dp0"\nif not exist .venv ( py -3 -m venv .venv && .venv\\Scripts\\pip install -r requirements-agent.txt )\n.venv\\Scripts\\python agent.py\n')
    (pkg / "start_agent.sh").write_text('#!/usr/bin/env bash\ncd "$(dirname "$0")"\n[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -r requirements-agent.txt; }\nexec .venv/bin/python agent.py\n')
    (pkg / "start_agent.sh").chmod(0o755); shutil.copy(ROOT / "scripts" / "autostart.py", pkg / "autostart.py")
    (pkg / "install_autostart.bat").write_text('@echo off\ncd /d "%~dp0"\nif not exist .venv ( py -3 -m venv .venv && .venv\\Scripts\\pip install -r requirements-agent.txt )\n.venv\\Scripts\\python autostart.py install agent\n')
    (pkg / "install_autostart.sh").write_text('#!/usr/bin/env bash\ncd "$(dirname "$0")"\n[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -r requirements-agent.txt; }\n.venv/bin/python autostart.py install agent\n')
    (pkg / "install_autostart.sh").chmod(0o755)
    (pkg / "README.txt").write_text("PulseCheck agent\n1. Install Python 3.10+.\n2. Run start_agent.bat (Windows) or ./start_agent.sh (macOS).\nIt enrolls itself with the server in agent.env; no administrator rights needed.\nTo start automatically at login run install_autostart.bat / ./install_autostart.sh (uninstall: python autostart.py uninstall agent).\n")
    zp = out / "pulsecheck-agent.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        for f in pkg.rglob("*"):
            if f.is_file(): z.write(f, Path("pulsecheck-agent") / f.relative_to(pkg))
    return zp, url, has_cert

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Build the agent package. Use --probe for an optional segment probe.")
    ap.add_argument("--probe", action="store_true", help="role=probe: a small agent placed in a network segment the central server cannot measure"); ap.add_argument("--name")
    a = ap.parse_args(); zp, url, has_cert = build(role="probe" if a.probe else "workstation", name=a.name)
    print(f"Created {zp}\nAgents will connect to {url}" + ("" if has_cert else "\nWARNING: no TLS certificate found; set PULSECHECK_TLS_CERT and start the server once."))

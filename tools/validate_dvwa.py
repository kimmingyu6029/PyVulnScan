"""Initialize and scan ONLY this project's disposable loopback DVWA compose stack."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from datetime import datetime, timezone

import requests
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:4289"
PROJECT = "pyvulnscan-validation-df06"


def main():
    container = subprocess.run(["docker", "compose", "-p", PROJECT, "-f", "demo/compose.dvwa.yml", "ps", "-q", "dvwa"],
                               cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()
    if not container:
        raise SystemExit("Start this project's demo/compose.dvwa.yml first.")
    inspected = json.loads(subprocess.run(["docker", "inspect", container], capture_output=True, text=True, encoding="utf-8", check=True).stdout)[0]
    assert inspected["Config"]["Labels"]["com.docker.compose.project"] == PROJECT
    assert inspected["HostConfig"]["PortBindings"]["80/tcp"] == [{"HostIp": "127.0.0.1", "HostPort": "4289"}]
    session = requests.Session()
    session.trust_env = False
    for attempt in range(30):
        try:
            setup = session.get(BASE + "/setup.php", timeout=5)
            if "could not connect" not in setup.text.lower() and setup.status_code == 200:
                break
        except requests.RequestException:
            pass
        time.sleep(1)
    else:
        raise SystemExit("DVWA not ready within 30 seconds")
    token = BeautifulSoup(setup.text, "html.parser").find("input", attrs={"name": "user_token"})
    result = session.post(BASE + "/setup.php", data={"create_db": "Create / Reset Database", "user_token": token["value"] if token else ""}, timeout=10)
    (ROOT / "reports" / "dvwa-setup.txt").write_text(BeautifulSoup(result.text, "html.parser").get_text("\n", strip=True), encoding="utf-8")
    cookies = "; ".join(f"{key}={value}" for key, value in session.cookies.items() if key != "security")
    cookies = (cookies + "; " if cookies else "") + "security=low"
    manifest = {"validated_at_utc": datetime.now(timezone.utc).isoformat(), "project": PROJECT,
                "image": inspected["Config"]["Image"], "image_id": inspected["Image"], "security": "low", "results": {}}
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    for name, path, expected in (
        ("xss", "/vulnerabilities/xss_r/?name=hello", "Potential Reflected XSS"),
        ("sqli", "/vulnerabilities/sqli/?id=1&Submit=Submit", "Potential Error-based SQL Injection"),
    ):
        command = [sys.executable, "main.py", "-u", BASE + path, "--scan", "all", "--delay", "0.05",
                   "--header", "Cookie: " + cookies, "-o", f"reports/dvwa-{name}.json", "--html", f"reports/dvwa-{name}.html"]
        process = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8")
        (ROOT / "reports" / f"dvwa-{name}-console.txt").write_text(process.stdout + process.stderr, encoding="utf-8")
        report = json.loads((ROOT / "reports" / f"dvwa-{name}.json").read_text(encoding="utf-8"))
        if process.returncode or not any(f["type"] == expected for f in report["findings"]):
            raise SystemExit(f"DVWA {name} validation failed; inspect reports/dvwa-{name}.json")
        manifest["results"][name] = {key: report[key] for key in ("target", "summary", "status", "requests_sent", "injection_points")}
    (ROOT / "reports" / "dvwa-validation.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    session.close()
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

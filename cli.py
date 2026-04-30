#!/usr/bin/env python3
import argparse
import json
import os
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

CHOICES = ["email/password", "google", "github", "guest"]


def req_json(url, method="GET", body=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, method=method, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode("utf-8"))


def prompt_multiselect():
    print("Choose enabled providers (comma-separated numbers):")
    for i, item in enumerate(CHOICES, 1):
        print(f"  {i}. {item}")
    selected = []
    for token in input("Selection: ").split(","):
        token = token.strip()
        if token.isdigit() and 1 <= int(token) <= len(CHOICES):
            selected.append(CHOICES[int(token) - 1])
    return sorted(set(selected), key=CHOICES.index)


def purge_login_files(project_dir: Path):
    removed = []
    for p in project_dir.rglob("*"):
        if p.is_file() and "login" in p.name.lower():
            p.unlink()
            removed.append(str(p))
    return removed


def write_env(project_dir: Path, api_key: str, base_url: str):
    env_path = project_dir / ".env"
    current = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
    lines = [ln for ln in current.splitlines() if not ln.startswith("GUARDFORGE_")]
    lines.extend([
        f"GUARDFORGE_API_KEY={api_key}",
        f"GUARDFORGE_BASE_URL={base_url}",
    ])
    env_path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8")


def write_html(project_dir: Path):
    html = """<!doctype html>
<html><head><meta charset='utf-8'><title>GuardForge Connected</title></head>
<body>
  <h1>GuardForge Auth Connected</h1>
  <div id='status'>Checking session...</div>
  <script>
    async function check() {
      const token = localStorage.getItem('guardforge_token');
      if (!token) return document.getElementById('status').textContent = 'No token in localStorage';
      const r = await fetch('/v1/auth/session', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({token})
      });
      const d = await r.json();
      document.getElementById('status').textContent = d.valid ? 'Session valid for '+d.claims.email : 'Invalid session';
    }
    check();
  </script>
</body></html>"""
    (project_dir / "auth-integration.html").write_text(html, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="GuardForge onboarding CLI")
    parser.add_argument("--project-dir", default=".")
    args = parser.parse_args()

    base_url = os.environ.get("AUTH_BASE_URL", "http://localhost:8000")
    project_dir = Path(args.project_dir).resolve()

    start = req_json(f"{base_url}/start")
    code = start["code"]
    print(f"Open and log in: {start['login_url']}")
    webbrowser.open(start["login_url"])

    print("Waiting for auth...")
    for _ in range(120):
        status = req_json(f"{base_url}/status?code={code}")
        if status["status"] == "authenticated":
            break
        time.sleep(2)
    else:
        print("Timed out")
        return 1

    user = status["user"]
    print(f"Authenticated: {user['name']} <{user['email']}>")

    providers = prompt_multiselect()
    print("Selected providers:", ", ".join(providers) or "none")
    if input("Confirm providers? [y/N]: ").lower() != "y":
        return 1

    print("This will override any current auth you have.")
    if input("Proceed and purge old login files? [y/N]: ").lower() != "y":
        return 1

    removed = purge_login_files(project_dir)
    write_env(project_dir, status["api_key"], base_url)
    write_html(project_dir)

    print("GuardForge setup complete.")
    print(f"API key saved to {(project_dir / '.env')}.")
    print(f"Removed {len(removed)} login files.")
    print("Store this for app session checks:")
    print(f"GUARDFORGE_TOKEN={status['token']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

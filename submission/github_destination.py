
"""Resolve or create the authorized submission repository using official Git credentials."""
import json
import os
import subprocess
from urllib.error import HTTPError
from urllib.request import Request, urlopen

OWNER = "winningzain25-wq"
NAME = "CyberGuard-AI"


def main():
    credentials = subprocess.run(
        ["git", "credential", "fill"],
        input=f"protocol=https\nhost=github.com\nusername={OWNER}\n\n",
        capture_output=True, text=True, check=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"},
    )
    token = dict(line.split("=", 1) for line in credentials.stdout.splitlines() if "=" in line)["password"]

    def request(route, payload=None):
        req = Request("https://api.github.com" + route,
                      data=json.dumps(payload).encode() if payload else None,
                      headers={"Authorization": f"Bearer {token}", "User-Agent": "CyberGuard release",
                               "Accept": "application/vnd.github+json", "Content-Type": "application/json"})
        with urlopen(req, timeout=20) as response:
            return json.load(response)

    if request("/user")["login"].lower() != OWNER:
        raise SystemExit("GitHub sign-in does not match the authorized owner.")
    try:
        repo = request(f"/repos/{OWNER}/{NAME}")
    except HTTPError as error:
        if error.code != 404:
            raise SystemExit(f"GitHub repository lookup failed with HTTP {error.code}.") from None
        try:
            repo = request("/user/repos", {"name": NAME, "private": False, "auto_init": False})
        except HTTPError as failure:
            raise SystemExit(f"GitHub repository creation failed with HTTP {failure.code}.") from None
    if repo["owner"]["login"].lower() != OWNER or not repo["permissions"]["push"]:
        raise SystemExit("The intended owner or push permission could not be verified.")
    print(json.dumps({key: repo[key] for key in ("full_name", "clone_url", "html_url", "private", "default_branch", "size")}))


if __name__ == "__main__":
    main()

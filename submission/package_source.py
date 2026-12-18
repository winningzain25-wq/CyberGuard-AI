from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import argparse, subprocess,re
root=Path.cwd()
parser=argparse.ArgumentParser()
parser.add_argument("--output", type=Path, required=True)
args=parser.parse_args()
out=args.output.resolve()
if out == root or root in out.parents:
 raise SystemExit("Release output must be outside the source checkout.")
out.mkdir(parents=True,exist_ok=True)
files=subprocess.check_output(["git","ls-files","-z","--cached","--others","--exclude-standard"]).decode().strip("\0").split("\0")
roots={"README.md","CYBERGUARD_COMPLETE_PROJECT_REPORT.md","Dockerfile","docker-compose.yml",".env.example",".gitignore",".dockerignore","Start-CyberGuard.ps1","CyberGuard Desktop.pyw","Repair CyberGuard.vbs","vercel.json","Publish CyberGuard.cmd"}
allowed=("backend/app/","backend/tests/","frontend/src/","knowledge_base/","lab/","windows/","submission/")
allowed_exact={"frontend/package.json","frontend/package-lock.json","frontend/index.html","frontend/vite.config.ts","frontend/tsconfig.json","backend/requirements.txt","backend/requirements-dev.txt","backend/constraints-windows.txt"}
allowed_exact.update({"docs/architecture.md", "docs/ml-impact.md", "docs/security-architecture.md",
                      "docs/saved-evidence-upgrade.md", "docs/ai-architecture.md", "frontend/public/favicon.ico",
                      *("frontend/public/submission/" + filename for filename in (
                          "demo.json", "coverage.json", "report.json", "report.csv", "report.sarif",
                          "report.html", "report.pdf", "executive.pdf", "release.json"))})
suffixes={".py",".ts",".tsx",".css",".json",".ps1",".js",".mjs",".cjs",".html",".ico",".md",".txt",".csv",".yml",".yaml",".woff",".woff2"}
patterns=[re.compile(r"AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9_-]{35,}|xox[bpars]-[A-Za-z0-9-]{15,}|-----BEGIN [A-Z ]*PRIVATE KEY-----",re.M)]
def eligible(name):
 p=Path(name)
 if any(x.lower() in {"runtime","local","samples","node_modules","__pycache__","dist",".vercel"} for x in p.parts):return False
 return name in roots or name in allowed_exact or (name.startswith(allowed) and (p.suffix in suffixes or p.name.endswith("Dockerfile")))
def scrub(s):
 s=re.sub(r"(?i)[CD]:[/\\]+Users[/\\]+[^/\\\r\n\x60]+(?:[/\\]+OneDrive[/\\]+Documents[/\\]+Desktop)?","<Windows user folder>",s)
 s=re.sub(r"(?i)D:[/\\]+CyberGuard-AI\b",".",s)
 return s
stage=out/"source-checkpoint"
stage.mkdir(exist_ok=False)
archive=out/"CyberGuard-AI-source-checkpoint.zip"
with ZipFile(archive,"w",ZIP_DEFLATED) as z:
 for name in sorted(set(files)):
  p=root/name
  if not eligible(name) or not p.is_file() or p.is_symlink():continue
  raw=p.read_bytes()
  if p.suffix not in {".ico",".pdf"}:
   s=raw.decode("utf-8-sig")
   if any(pattern.search(s) for pattern in patterns):raise SystemExit("Potential secret in "+name)
   if p.suffix==".md": raw=scrub(s).encode()
   if re.search(r"(?i)[A-Z]:[/\\]+Users[/\\]+[^/\\\r\n]+",raw.decode("utf-8-sig")):
    raise SystemExit("Local user path in "+name)
  dest=stage/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
  z.writestr(name,raw)
with ZipFile(archive) as z:
 assert z.testzip() is None and "README.md" in z.namelist()
 print(archive,len(z.namelist()))

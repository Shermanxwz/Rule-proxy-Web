"""Reject credential material and private deployment inputs. Emit names, never matched text."""
from pathlib import Path
import json
import os
import re
import subprocess
import sys
import zipfile

base = "4e8aff9fae8905e85e5550325bd731baad52b125"
patterns = {
    "private key": rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\s+[A-Za-z0-9+/]{25}",
    "service credential": rb"(?:gh[pousr]_[A-Za-z0-9]{34,}|github_pat_[A-Za-z0-9_]{60,}|AKIA[A-Z0-9]{16}|AIza[\w-]{35}|\bsk-(?:proj-)?[A-Za-z0-9_-]{35,})",
    "URL credentials": rb"https?://[\w.-]+:[^/\s\x00]{3,80}@[\w.-]+",
    "private hostname": rb"(?i)(?<![a-z0-9-])(?:[a-z0-9-]{1,63}\.){1,6}[0-9]{5,}\.(?:xyz|cn|com|net)\b|(?<![a-z0-9-])[a-z0-9-]{1,63}\.(?:home\.arpa|lan)\b",
    "operator path": rb"/root/(?:CodexConversations|workspaces|\.config)/|/data/adb/[^'\s/]{8,}/(?:private|keys)/",
}
contact = re.compile(rb"(?i)\b[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,12}\b")
extra = [s.encode().lower() for s in os.environ.get("PRIVATE_MARKERS","").splitlines() if len(s)>=5]
failed = set()
count = 0


def check(path, data):
    global count
    count += 1
    name = Path(path).name.lower()
    if (name.endswith((".pem",".p12",".jks",".keystore",".key",".pk8",".env",".sqlite",".log"))
            or name in {"source.yaml","webdav.json","local.properties","ruleproxy_android_apps.json"}
            or (name == "ruleproxy.json" and path != "sync/ruleproxy.json")):
        failed.add((path,"private file"))
    # GEO databases are official, digest-verified lists of public sites and private DNS suffixes.
    geo = path in ("assets/geoip.dat", "assets/geosite.dat", "assets/country.mmdb", "assets/GeoLite2-ASN.mmdb")
    if name == "libmihomo.so":
        # Go places adjacent strings in read-only data. Report shape only, never the matched bytes.
        for token in re.finditer(rb"sk-[A-Za-z0-9_-]{35,}",data):
            prefix = data[max(0,token.start()-1):token.start()]
            print("Mihomo token shape", path, "embedded in identifier", bool(re.fullmatch(rb"\w",prefix)),
                  "length",len(token[0]))
    for kind, pattern in patterns.items():
        if geo and kind == "private hostname":
            continue
        if kind == "private hostname" and not any(t in data for t in (b".xyz",b".cn",b".com",b".net",b".lan",b".arpa")):
            continue
        match = re.search(pattern,data)
        if match:
            if kind == "service credential":
                family = next((k for k in (b"gh",b"github",b"AKIA",b"AIza",b"sk-") if match[0].startswith(k)),b"unknown")
                print("Credential family",family.decode(),"length",len(match[0]))
            failed.add((path,kind))
    if any(marker in data.lower() for marker in extra):
        failed.add((path,"private identifier"))
    # Upstream license text and third-party native code carry public author credits.
    if b"\0" not in data and "license" not in name and "notice" not in name:
        for address in contact.findall(data):
            domain = address.lower().split(b"@")[-1]
            if domain not in (b"example.org",b"example.com",b"example.test",b"users.noreply.github.com"):
                failed.add((path,"contact address"))


def git(*args):
    return subprocess.check_output(["git",*args])


def github_test_merge(commit):
    """Identify GitHub's synthetic pull-request merge ref."""
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request" or os.environ.get("GITHUB_SHA") != commit:
        return False
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        pr = event["pull_request"]
        if os.environ.get("GITHUB_REF") != f"refs/pull/{event['number']}/merge":
            return False
        parents = git("show", "-s", "--format=%P", commit).decode("ascii").split()
        return parents == [pr["base"]["sha"], pr["head"]["sha"]]
    except (KeyError, OSError, TypeError, ValueError):
        return False


def github_pr_merge(commit):
    """Identify a GitHub-created two-parent pull-request merge commit."""
    try:
        parents = git("show", "-s", "--format=%P", commit).decode("ascii").split()
        if len(parents) != 2:
            return False
        subject = git("show", "-s", "--format=%s", commit).decode("utf-8", "replace").strip()
        # The merge API also permits GitHub's descriptive Title (#123)
        # convention. Only the committer's exact service mailbox is omitted.
        return bool(re.match(r"^Merge pull request #[0-9]+ from ", subject)
                    or re.fullmatch(r".+ \(#[1-9][0-9]*\)", subject))
    except (OSError, ValueError):
        return False


def commit_metadata(commit):
    # GitHub creates synthetic PR test merges and merged PR commits whose
    # committer is GitHub itself. Omit only that exact service mailbox in
    # that field. Scan both names, author email, full message, both parents'
    # histories and merged files.
    fmt = "%an %ae %cn %ce %B"
    if github_test_merge(commit) or github_pr_merge(commit):
        identity = git("show", "-s", "--format=%cn <%ce>", commit).rstrip(b"\r\n")
        if identity == b"GitHub <noreply" + b"@github.com>":
            fmt = "%an %ae %cn %B"
    return git("show", "-s", "--format=" + fmt, commit)


if __name__ == "__main__":
    if len(sys.argv)==1:
        for commit in git("rev-list",base+"..HEAD").decode().split():
            check("commit/"+commit,commit_metadata(commit))
            filenames = git("diff-tree","-m","--no-commit-id","--diff-filter=ACMRT","--name-only","-r","-z",commit,"--")
            for raw in filenames.split(b"\0"):
                if not raw:
                    continue
                name = raw.decode()
                spec=commit+":"+name
                if git("ls-tree",commit,"--",name).startswith(b"160000 "):
                    continue
                check(name,git("show",spec))
    else:
        for arg in sys.argv[1:]:
            path=Path(arg)
            if path.suffix in (".zip",".apk"):
                with zipfile.ZipFile(path) as bundle:
                    for member in bundle.namelist():
                        if path.suffix==".apk" and ("ci_dav" in member or member.endswith("/dav.crt")):
                            failed.add((member,"fixture certificate"))
                        check(member,bundle.read(member))
            else:
                check(path.name,path.read_bytes())
    if failed:
        for path,reason in sorted(failed):
            print("::error::",path,reason)
        sys.exit(1)
    print("Privacy checks passed for",count,"entries")

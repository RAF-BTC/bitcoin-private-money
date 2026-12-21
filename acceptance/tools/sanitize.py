"""Remove machine-specific paths from F's publishable files (the repository is public).

Rewrites, in every text file of acceptance/ and research/F-adversary/ that git would track (tracked or
untracked-but-not-ignored): the repository root -> repo-relative paths, the user's home -> "~", the
temporary/scratch folders -> "<scratchpad>" / "<tmp>". Nothing is computed from constants: the paths
come from the running environment, so the script itself contains no user or host name.
Usage (from the repo root): python3 -m acceptance.tools.sanitize [--check] [path ...]
With paths, only the files under them are examined.
"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOME = os.path.expanduser("~")
AREAS = ["acceptance", os.path.join("research", "F-adversary")]


def files(areas):
    out = set()
    for args in (["ls-files"], ["ls-files", "--others", "--exclude-standard"]):
        r = subprocess.run(["git", "-C", ROOT] + args + ["--"] + areas, capture_output=True, text=True, check=True)
        out.update(x for x in r.stdout.splitlines() if x)
    return sorted(out)


def rules():
    tmp = os.path.realpath(tempfile.gettempdir())
    rs = []
    scratch = os.environ.get("F_SCRATCHPAD")
    if scratch:
        rs.append((re.escape(os.path.realpath(scratch)), "<scratchpad>"))
    rs += [(re.escape(ROOT) + "/", ""), (re.escape(ROOT), "."),
           (r"/private/tmp/[^/\s\"']+/[^\s\"']*/scratchpad", "<scratchpad>"),
           (r"/private/tmp/[^\s\"']*", "<tmp>"),
           (re.escape(tmp) + r"/[^\s\"']*", "<tmp>"),
           (re.escape(HOME) + "/", "~/"), (re.escape(HOME), "~")]
    return [(re.compile(a), b) for a, b in rs]


def main():
    check = "--check" in sys.argv
    paths = [a for a in sys.argv[1:] if a != "--check"]
    rs, dirty = rules(), []
    for f in files(paths or AREAS):
        p = os.path.join(ROOT, f)
        # never rewrite code (its regexes would match themselves): only data, logs and documents
        if f.endswith((".py", ".rs", ".cjs", ".toml", ".lock")) or not os.path.isfile(p) or os.path.getsize(p) > 20_000_000:
            continue
        try:
            s = open(p, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            continue
        t = s
        for a, b in rs:
            t = a.sub(b, t)
        if t != s:
            dirty.append(f)
            if not check:
                open(p, "w", encoding="utf-8").write(t)
    print(("would change " if check else "changed ") + "%d files" % len(dirty))
    for f in dirty[:50]:
        print("  " + f)
    sys.exit(1 if check and dirty else 0)


if __name__ == "__main__":
    main()

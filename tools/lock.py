#!/usr/bin/env python3
"""Read and check deploy/lock.toml (stdlib only; run with `python3 -I`).

  tools/lock.py get KEY                 print a value (dotted key; lists one per line)
  tools/lock.py check                   fail if build script, qdrant.sh or CI drift from the lock
  tools/lock.py build-record PREFIX WORKER OUT
                                        write the digests of a build and compare them with
                                        [openfhe.reference_build] (exit 3 on mismatch)
"""
import hashlib
import json
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "deploy" / "lock.toml"
LIBS = ("libOPENFHEcore", "libOPENFHEpke", "libOPENFHEbinfhe")


def load():
    with open(LOCK, "rb") as f:
        return tomllib.load(f)


def get(lock, key):
    v = lock
    for part in key.split("."):
        v = v[part]
    return v


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(lock):
    problems = []
    o, q, p = lock["openfhe"], lock["qdrant"], lock["postgres"]
    build = (ROOT / "tools" / "build-openfhe-worker.sh").read_text()
    if "tools/lock.py" not in build:
        problems.append("tools/build-openfhe-worker.sh does not read deploy/lock.toml")
    qsh = (ROOT / "tools" / "dev" / "qdrant.sh").read_text()
    for var, val in [
        ("QDRANT_VERSION", q["version"]),
        ("QDRANT_COMMIT", q["commit"]),
        ("QDRANT_ASSET", q["asset"]),
        ("QDRANT_TGZ_SHA256", q["tgz_sha256"]),
        ("QDRANT_BIN_SHA256", q["bin_sha256"]),
    ]:
        if f'{var}="{val}"' not in qsh:
            problems.append(f"tools/dev/qdrant.sh: {var} differs from the lock")
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    images = re.findall(r"^\s*image:\s*(\S+)\s*$", ci, re.M)
    if not images:
        problems.append("ci.yml: no service image found")
    for img in images:
        if img.startswith("postgres") and img != p["image"]:
            problems.append(f"ci.yml: service image {img} is not the locked {p['image']}")
    for var, val in [("OPENFHE_TAG", o["tag"]), ("OPENFHE_COMMIT", o["commit"])]:
        m = re.search(rf"^\s*{var}:\s*(\S+)\s*$", ci, re.M)
        if m and m.group(1) != val:
            problems.append(f"ci.yml: {var} {m.group(1)} differs from the lock")
    if "@sha256:" not in p["image"]:
        problems.append("lock: postgres.image must be pinned by digest")
    return problems


def build_record(lock, prefix, worker, out):
    lib = pathlib.Path(prefix) / "lib"
    o = lock["openfhe"]
    rec = {
        "openfhe_tag": o["tag"],
        "openfhe_commit": o["commit"],
        "cmake_flags": o["cmake_flags"],
        "digests": {},
    }
    for name in LIBS:
        cands = sorted(lib.glob(f"{name}.so.*.*.*")) or sorted(lib.glob(f"{name}.so"))
        if not cands:
            print(f"missing {name} under {lib}", file=sys.stderr)
            return 2
        rec["digests"][name] = sha256(cands[0])
    rec["digests"]["worker"] = sha256(worker)
    pathlib.Path(out).write_text(json.dumps(rec, indent=2) + "\n")
    ref = o["reference_build"]
    diff = [k for k, v in rec["digests"].items() if ref.get(k) != v]
    for k in diff:
        print(f"{k}: {rec['digests'][k]} (reference {ref.get(k)})", file=sys.stderr)
    return 3 if diff else 0


def main(argv):
    lock = load()
    if len(argv) == 3 and argv[1] == "get":
        v = get(lock, argv[2])
        print("\n".join(v) if isinstance(v, list) else v)
        return 0
    if len(argv) == 2 and argv[1] == "check":
        problems = check(lock)
        for p in problems:
            print(p, file=sys.stderr)
        return 1 if problems else 0
    if len(argv) == 5 and argv[1] == "build-record":
        return build_record(lock, *argv[2:])
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))

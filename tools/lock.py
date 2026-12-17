#!/usr/bin/env python3
"""Read and check deploy/lock.toml (stdlib only; run with `python3 -I`).

  tools/lock.py get KEY                 print a value (dotted key; lists one per line)
  tools/lock.py check                   fail if the build script, CMake, qdrant.sh, CI or the
                                        deployment examples drift from the lock
  tools/lock.py build-record PREFIX WORKER OUT [PROVENANCE]
                                        write the digests of a build and compare them with
                                        [openfhe.reference_build] (exit 3 on mismatch or when
                                        PROVENANCE is not "verified")

`LOCK_ROOT` (tests only) checks another tree instead of this repository.
"""
import hashlib
import json
import os
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(os.environ.get("LOCK_ROOT") or pathlib.Path(__file__).resolve().parent.parent)
LIBS = ("libOPENFHEcore", "libOPENFHEpke", "libOPENFHEbinfhe")


def load(root=ROOT):
    with open(root / "deploy" / "lock.toml", "rb") as f:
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


def read(root, rel, problems):
    path = root / rel
    try:
        return path.read_text()
    except OSError:
        problems.append(f"{rel}: missing")
        return ""


def check(lock, root=ROOT):
    problems = []
    o, q, p = lock["openfhe"], lock["qdrant"], lock["postgres"]
    build = read(root, "tools/build-openfhe-worker.sh", problems)
    if "tools/lock.py" not in build:
        problems.append("tools/build-openfhe-worker.sh does not read deploy/lock.toml")
    qsh = read(root, "tools/dev/qdrant.sh", problems)
    for var, val in [
        ("QDRANT_VERSION", q["version"]),
        ("QDRANT_COMMIT", q["commit"]),
        ("QDRANT_ASSET", q["asset"]),
        ("QDRANT_TGZ_SHA256", q["tgz_sha256"]),
        ("QDRANT_BIN_SHA256", q["bin_sha256"]),
    ]:
        if f'{var}="{val}"' not in qsh:
            problems.append(f"tools/dev/qdrant.sh: {var} differs from the lock")
    problems += check_ci(lock, root)
    cml = read(root, "workers/openfhe-ckks/CMakeLists.txt", problems)
    for var, val in [
        ("QSEC_OPENFHE_VERSION", o["tag"].removeprefix("v")),
        ("QSEC_OPENFHE_COMMIT", o["commit"]),
    ]:
        m = re.search(rf'^\s*set\({var}\s+"([^"]*)"\)', cml, re.M)
        if not m:
            problems.append(f"workers/openfhe-ckks/CMakeLists.txt: {var} is not set")
        elif m.group(1) != val:
            problems.append(
                f"workers/openfhe-ckks/CMakeLists.txt: {var} {m.group(1)} differs from the lock"
            )
    problems += check_deploy(lock, root)
    if "@sha256:" not in p["image"]:
        problems.append("lock: postgres.image must be pinned by digest")
    if "@sha256:" not in q.get("image", ""):
        problems.append("lock: qdrant.image must be pinned by digest")
    return problems


def check_ci(lock, root):
    problems = []
    o, p, c = lock["openfhe"], lock["postgres"], lock["container"]
    ci = read(root, ".github/workflows/ci.yml", problems)
    images = re.findall(r"^\s*image:\s*(\S+)\s*$", ci, re.M)
    if not any(img.startswith("postgres") for img in images):
        problems.append("ci.yml: no postgres service image found")
    for img in images:
        if img.startswith("postgres") and img != p["image"]:
            problems.append(f"ci.yml: service image {img} is not the locked {p['image']}")
    for var, val in [("OPENFHE_TAG", o["tag"]), ("OPENFHE_COMMIT", o["commit"])]:
        m = re.search(rf"^\s*{var}:\s*(\S+)\s*$", ci, re.M)
        if not m:
            problems.append(f"ci.yml: {var} is not set (the OpenFHE cache key depends on it)")
        elif m.group(1) != val:
            problems.append(f"ci.yml: {var} {m.group(1)} differs from the lock")
    # Third-party actions run with the job's token: pin them to a commit, not a movable tag.
    for ref in re.findall(r"^\s*-?\s*uses:\s*(\S+)", ci, re.M):
        if ref.startswith("./"):
            continue
        if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref):
            problems.append(f"ci.yml: action {ref} is not pinned to a commit SHA")
    toolchains = set(re.findall(r"^\s*toolchain:\s*(\S+)\s*$", ci, re.M))
    msrv = rust_version(root, problems)
    for want, what in [(c["rust_toolchain"], "[container].rust_toolchain"), (msrv, "the MSRV")]:
        if want and want not in toolchains:
            problems.append(f"ci.yml: no job uses toolchain {want} ({what})")
    for t in toolchains - {c["rust_toolchain"], msrv}:
        problems.append(f"ci.yml: toolchain {t} is neither the locked toolchain nor the MSRV")
    return problems


def rust_version(root, problems):
    m = re.search(r'^rust-version\s*=\s*"([^"]+)"', read(root, "Cargo.toml", problems), re.M)
    if not m:
        problems.append("Cargo.toml: no workspace rust-version")
        return None
    v = m.group(1)
    return v if v.count(".") == 2 else v + ".0"


def check_deploy(lock, root):
    """The deployment examples use exactly the locked inputs."""
    problems = []
    o, q, p, c = lock["openfhe"], lock["qdrant"], lock["postgres"], lock["container"]
    example = read(root, "deploy/qdrant-sec.example.toml", problems)
    m = re.search(r'^worker_sha256\s*=\s*"([0-9a-f]{64})"', example, re.M)
    if not m:
        problems.append("deploy/qdrant-sec.example.toml: no ckks.worker_sha256")
    elif m.group(1) != o["reference_build"]["worker"]:
        problems.append(
            "deploy/qdrant-sec.example.toml: worker_sha256 is not [openfhe.reference_build].worker"
        )
    docker = read(root, "deploy/docker/Dockerfile", problems)
    for arg, val in [
        ("BASE_IMAGE", c["base_image"]),
        ("RUSTUP_VERSION", c["rustup_version"]),
        ("RUSTUP_INIT_SHA256", c["rustup_init_sha256"]),
        ("RUST_TOOLCHAIN", c["rust_toolchain"]),
        ("LOCK_STRICT", "1"),
    ]:
        m = re.search(rf"^ARG {arg}=(\S+)\s*$", docker, re.M)
        if not m:
            problems.append(f"deploy/docker/Dockerfile: ARG {arg} has no default")
        elif m.group(1) != val:
            problems.append(f"deploy/docker/Dockerfile: ARG {arg}={m.group(1)} differs from the lock")
    if "@sha256:" not in c["base_image"]:
        problems.append("lock: container.base_image must be pinned by digest")
    compose = read(root, "deploy/compose/compose.yaml", problems)
    images = re.findall(r"^\s*image:\s*(\S+)\s*$", compose, re.M)
    for want, name in [(p["image"], "postgres"), (q.get("image", ""), "qdrant/qdrant")]:
        found = [i for i in images if i.startswith(name.split(":")[0])]
        if found != [want]:
            problems.append(f"deploy/compose/compose.yaml: {name} image {found} is not the locked {want}")
    return problems


def build_record(lock, prefix, worker, out, provenance="verified"):
    lib = pathlib.Path(prefix) / "lib"
    o = lock["openfhe"]
    rec = {
        "openfhe_tag": o["tag"],
        "openfhe_commit": o["commit"],
        "cmake_flags": o["cmake_flags"],
        "openfhe_provenance": provenance,
        "digests": {},
    }
    for name in LIBS:
        # The locked build is static (lib<name>_static.a); a shared dev prefix is recorded too.
        cands = (
            sorted(lib.glob(f"{name}_static.a"))
            or sorted(lib.glob(f"{name}.so.*.*.*"))
            or sorted(lib.glob(f"{name}.so"))
        )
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
    if provenance != "verified":
        print("OpenFHE prefix provenance is unverified (no matching stamp)", file=sys.stderr)
        return 3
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
    if len(argv) in (5, 6) and argv[1] == "build-record":
        return build_record(lock, *argv[2:])
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))

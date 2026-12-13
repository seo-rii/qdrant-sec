#!/usr/bin/env python3
"""Check the crate dependency layering (docs/design/v2-architecture.md §1) against
`cargo metadata` (stdlib only; run with `python3 -I`, from the workspace root or anywhere).

  tools/check-layering.py              check the workspace (exit 1 on a violation)
  tools/check-layering.py --print      print the internal dependency graph

ALLOWED is the source of truth for the "의존 방향" diagram in the design document: a normal or
build dependency between workspace crates must be listed here. Dev-dependencies are free,
except that nothing may depend on the test-only crate sec-testkit outside [dev-dependencies].
FORBIDDEN_EXTERNAL keeps network and database clients out of the pure crates.
"""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

ALLOWED = {
    "sec-protocol": set(),
    "sec-crypto": {"sec-protocol"},
    "sec-policy": {"sec-protocol", "sec-crypto"},
    "sec-state": {"sec-protocol", "sec-crypto"},
    "sec-ckks": {"sec-protocol"},
    "sec-private-index": {"sec-protocol", "sec-crypto"},
    "sec-qdrant-adapter": {"sec-protocol"},
    "sec-service": {
        "sec-protocol",
        "sec-crypto",
        "sec-policy",
        "sec-state",
        "sec-ckks",
        "sec-qdrant-adapter",
    },
    # The SDK never links server crates (policy, state, adapter, service). sec-ckks provides
    # the worker pool for client-side CKKS encryption (LocalCkksEncryptor).
    "sec-client": {"sec-protocol", "sec-crypto", "sec-private-index", "sec-ckks"},
    "sec-client-py": {"sec-protocol", "sec-client"},
    "sec-migrate": {"sec-protocol", "sec-crypto", "sec-client"},
    "sec-testkit": set(),
}

NETWORK_AND_DB = {
    "reqwest",
    "hyper",
    "axum",
    "tonic",
    "tokio-postgres",
    "deadpool-postgres",
    "postgres",
}
FORBIDDEN_EXTERNAL = {
    "sec-protocol": NETWORK_AND_DB | {"tokio"},
    "sec-crypto": NETWORK_AND_DB | {"tokio"},
    "sec-private-index": NETWORK_AND_DB,
    "sec-ckks": NETWORK_AND_DB,
    "sec-policy": NETWORK_AND_DB,
}


def metadata():
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)


def edges(meta):
    """{crate: {(dep, kind)}} for workspace crates; kind is normal, build or dev."""
    names = {p["name"] for p in meta["packages"]}
    graph = {}
    for p in meta["packages"]:
        graph[p["name"]] = {
            (d["name"], d["kind"] or "normal") for d in p["dependencies"] if d["name"] in names
        }
    external = {
        p["name"]: {d["name"] for d in p["dependencies"] if d["kind"] is None and d["name"] not in names}
        for p in meta["packages"]
    }
    return graph, external


def check(graph, external):
    problems = []
    for crate in sorted(graph):
        if crate not in ALLOWED:
            problems.append(f"{crate}: not in the layering table (tools/check-layering.py ALLOWED)")
            continue
        for dep, kind in sorted(graph[crate]):
            if dep == crate:
                continue
            if dep == "sec-testkit" and kind != "dev":
                problems.append(f"{crate} -> sec-testkit as a {kind} dependency (test-only crate)")
            elif kind != "dev" and dep not in ALLOWED[crate]:
                problems.append(f"{crate} -> {dep} ({kind}) is not an allowed layer edge")
    for crate, banned in FORBIDDEN_EXTERNAL.items():
        for dep in sorted(external.get(crate, set()) & banned):
            problems.append(f"{crate} depends on {dep} (no network or database client allowed)")
    return problems


def main(argv):
    graph, external = edges(metadata())
    if argv[1:] == ["--print"]:
        for crate in sorted(graph):
            deps = sorted(d for d, k in graph[crate] if k != "dev" and d != crate)
            print(f"{crate} -> {', '.join(deps) or '-'}")
        return 0
    problems = check(graph, external)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

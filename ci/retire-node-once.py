"""Temporary operator-only migration. This file is removed after the verified cutover."""
import json
import os
import re
import subprocess as sp
import time

REPO = "chengslog/layolink-server"
BASE = "users/chengslog/packages/container/layolink-server"
IMAGE = "ghcr.io/" + REPO
PRIOR_GO = "sha256:d1f3dd27de14f59b1542332c9cc1b7a9df7eee9774b9a994814efa2089816c87"
PRIOR_FIXED = "go-sha-3c7f3ee5778d94dda77dd13370de744c71438f6f"
NODE = ["node", "server.mjs", "serve"]
ISSUER = ["python", "-Bu", "issue.py"]
# Every entry is independently tied to the original private Actions push receipt.
HISTORY = [
    (51005421728, "4b41e7cb0f79167fd67e1c0747b930cc6309e6f2", "sha256:bf53a6dfe8a849b67bf2358984ec91ffe141b455cb4fd68ba1f536851d0de12f", NODE),
    (51005805496, "272f2e91099f6a59e8c0a26ba9e6ef38bd711ab3", "sha256:252eea4f9e5df3903b6b806487b67aebc951c1d3f140963c57d57dc980a5d202", NODE),
    (51031123717, "580b8cff935ce07144323d700886e681e31b71d9", "sha256:e209275a61c036723672fcbb6cfce518c2bf4d6eced2d156deebe62adcb094a3", NODE),
    (51278869485, "bc8dcb73b59f3f79e6e720c05138f62905a73018", "sha256:13441425d177d3ef30c20bf1f9233a60cad72ee8f7921cf29b299d91e06229e0", NODE),
    (51278869485, "bc8dcb73b59f3f79e6e720c05138f62905a73018", "sha256:bfdac87f3f72a5738eefecfba0c192c0d260ced24d50f8f42a193e73f683dc52", ISSUER),
]


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def api(path):
    return json.loads(sp.check_output(["gh", "api", path]))


def head():
    current = api("repos/" + REPO + "/commits/main")["sha"]
    require(current == os.environ["GITHUB_SHA"], "stale workflow")
    pkg = api(BASE)
    require(pkg["visibility"] == "private" and pkg["name"] == "layolink-server" and
            pkg["package_type"] == "container", "private package required")
    return current


def entries():
    pages = json.loads(sp.check_output(["gh", "api", "--paginate", "--slurp", BASE + "/versions?per_page=100"]))
    items = {}
    for page in pages:
        for row in page:
            info = row["metadata"]
            require(info["package_type"] == "container" and type(row["id"]) is int, "invalid package metadata")
            require(row["name"] not in items, "duplicate digest")
            items[row["name"]] = (row["id"], sorted(info["container"]["tags"]))
    return items


def report(stage, items):
    for digest, (number, tags) in items.items():
        print(stage, json.dumps(dict(id=number, digest=digest, tags=tags), sort_keys=True), flush=True)


def verify_history(record, digest, tags, retire):
    run, revision, known, command = record
    require(known == digest and digest != PRIOR_GO, "digest not explicitly authorized")
    expected = ["sha-" + revision] if command == NODE else ["issuer", "issuer-sha-" + revision]
    if not retire and command == NODE and run == 51278869485 and "latest" in tags:
        expected.append("latest")
    require(tags == sorted(expected), "unexpected tags for " + digest)
    if retire:
        require("latest" not in tags and "go" not in tags, "protected channel")
    historical = api(f"repos/{REPO}/actions/runs/{run}")
    require(historical["head_sha"] == revision and historical["event"] == "push"
            and historical["head_branch"] == "main" and historical["repository"]["full_name"] == REPO,
            "historical run did not build this revision")
    ref = IMAGE + "@" + digest
    sp.run(["docker", "pull", "--quiet", ref], check=True, stdout=sp.DEVNULL)
    detail, = json.loads(sp.check_output(["docker", "image", "inspect", ref]))
    cfg = detail["Config"]
    labels = cfg["Labels"]
    require(ref in detail["RepoDigests"] and (detail["Os"], detail["Architecture"]) == ("linux", "amd64"),
            "manifest identity mismatch")
    require(labels["org.opencontainers.image.source"] == "https://github.com/" + REPO
            and labels["org.opencontainers.image.revision"] == revision, "OCI source mismatch")
    require(cfg["Cmd"] == command and cfg.get("Entrypoint") != ["/layolink"]
            and cfg["User"] == ("node" if command == NODE else "1000:1000"), "not a verified retired runtime")
    print("MATCH", json.dumps(dict(digest=digest, revision=revision, run=run, command=command,
          source=labels["org.opencontainers.image.source"], tags=tags)), flush=True)


def guard(items, sha, digest):
    require(PRIOR_GO in items and PRIOR_FIXED in items[PRIOR_GO][1], "missing original Go build")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and digest in items, "unknown release")
    for tag in ("latest", "go", "go-sha-" + sha):
        require([d for d, (_, tags) in items.items() if tag in tags] == [digest], "unverified channel " + tag)


def run():
    env = os.environ
    require(env["GITHUB_REPOSITORY"] == REPO and env["GITHUB_REPOSITORY_ID"] == "1506773267"
            and env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_REF"] == "refs/heads/main"
            and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "chengslog"
            and env["GITHUB_RUN_ATTEMPT"] == "1", "invalid execution context")
    operation = env["OPERATION"]
    require(operation in ("inventory", "retire"), "manual operation required")
    retire = operation == "retire"
    sha = head()
    initial = entries()
    report("BEFORE", initial)
    if retire:
        release = env["RELEASE_RUN"]
        require(re.fullmatch("[1-9][0-9]+", release), "release run ID required")
        base = f"repos/{REPO}/actions/runs/{release}"
        workflow = api(base)
        require(workflow["head_sha"] == sha and workflow["head_branch"] == "main" and workflow["event"] == "push"
                and workflow["path"] == ".github/workflows/publish.yml" and workflow["conclusion"] == "success",
                "release must pass first")
        jobs = {j["name"]: j["conclusion"] for j in api(base + "/jobs")["jobs"]}
        require(jobs.get("fresh-latest") == jobs.get("verify-publish") == "success", "missing isolated pull proof")
        guard(initial, sha, env["VERIFIED_DIGEST"])
    approved = []
    for record in HISTORY:
        digest = record[2]
        if digest not in initial:
            print("ABSENT", digest)
            continue
        version_id, tags = initial[digest]
        verify_history(record, digest, tags, retire)
        approved.append((version_id, digest, tags))
    exact = ",".join(str(row[0]) for row in approved)
    print("Exact legacy IDs in receipt order", exact, flush=True)
    if not retire:
        return
    require(exact and exact == env["APPROVED_IDS"], "exact ordered and individually reviewed legacy IDs required")
    expected = dict(initial)
    for number, digest, tags in approved:
        require(head() == sha and entries() == expected, "package changed during review")
        guard(expected, sha, env["VERIFIED_DIGEST"])
        require(digest != env["VERIFIED_DIGEST"] and digest != PRIOR_GO, "protected release")
        path = f"{BASE}/versions/{number}"
        row = api(path)
        require(row["id"] == number and row["name"] == digest and row["metadata"]["package_type"] == "container"
                and sorted(row["metadata"]["container"]["tags"]) == tags, "version changed")
        sp.run(["gh", "api", "--method", "DELETE", path, "--silent"], check=True)
        expected.pop(digest)
        for _ in range(8):
            if entries() == expected:
                break
            time.sleep(3)
        else:
            raise RuntimeError("unexpected result, stopped before next deletion")
        print("RETIRED", number, digest, ",".join(tags), flush=True)
    final = entries()
    require(final == expected, "protected inventory mismatch")
    guard(final, sha, env["VERIFIED_DIGEST"])
    report("AFTER", final)


if __name__ == "__main__":
    run()

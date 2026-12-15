# SPDX-License-Identifier: Apache-2.0
"""In-memory oracle for one bounded test scenario, discarded between runs."""

import hashlib
import json

from google.protobuf.json_format import MessageToDict


def digest(deps):
    objects = []
    for dep in deps:
        row = dict(dep, version=dep.get("version", ""))
        objects.append(json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return hashlib.sha256(("[" + ",".join(sorted(objects)) + "]").encode()).hexdigest()


class Receiver:
    def __init__(self):
        self.findings = {}
        self.parts = {}
        self.latest = 0
        self.inventory = None

    def receive(self, request):
        assert request.context.HasField("resource")
        row = MessageToDict(request, preserving_proto_field_name=True)
        if "findings" in row:
            assert len({f["instance_id"] for f in row["findings"]}) == 1
            return [f.get("event_id", "") for f in row["findings"] if not self.finding(f)]
        part = row["snapshot"]
        return [] if self.snapshot(part) else [part["event_id"]]

    def finding(self, f):
        key = f.get("event_id")
        if not (key and f.get("finding_id") and f.get("rule") and f.get("instance_id")
                and int(f.get("time_unix_nano", 0)) > 0 and f.get("fingerprint_version") == 1
                and "sink" in f and "coverage" in f
                and f.get("attack_evidence", {}).get("status") in ("unknown", "suspected", "no_evidence")):
            return False
        return self.findings.setdefault(key, f) == f

    def snapshot(self, part):
        count, index = part.get("part_count", 1), part.get("part_index", 0)
        if ("part_index" in part) != ("part_count" in part) or index >= count:
            return False
        if "part_count" in part and count < 2:
            return False
        if not part.get("snapshot_hash") or not part.get("collection_id"):
            return False
        key = part["instance_id"], part["collection_id"]
        parts = self.parts.setdefault(key, {})
        if index in parts:
            return parts[index] == part
        fields = ("time_unix_nano", "started_at_unix_nano", "uptime_ms", "snapshot_hash", "part_count")
        if parts and any(next(iter(parts.values())).get(k) != part.get(k) for k in fields):
            return False
        parts[index] = part
        if len(parts) < count:
            return True
        rows = [parts[i] for i in range(count)]
        deps = [d for p in rows for d in p.get("dependencies", [])]
        if digest(deps) != part["snapshot_hash"]:
            del parts[index]
            return False
        if int(part["time_unix_nano"]) >= self.latest:
            self.latest = int(part["time_unix_nano"])
            self.inventory = dict(instance_id=key[0], collection_id=key[1],
                                  dependencies=deps, snapshot_hash=part["snapshot_hash"],
                                  event_ids=[p["event_id"] for p in rows])
        return True

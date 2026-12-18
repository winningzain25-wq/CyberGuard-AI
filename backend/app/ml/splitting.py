
"""Leakage-resistant, label-blind component assignment."""
from collections import Counter, defaultdict
from hashlib import sha256

from .dataset import SourceError

PARTITIONS = ("train", "validation", "test")
RATIOS = dict(zip(PARTITIONS, (0.70, 0.15, 0.15)))
GROUP_FIELDS = ("source_report_id", "project_group_id", "finding_group_id", "near_duplicate_group_id")


def components(records, pairs):
    parent = {record.record_id: record.record_id for record in records}

    def root(member):
        while parent[member] != member:
            parent[member] = parent[parent[member]]
            member = parent[member]
        return member

    def union(left, right):
        a, b = sorted((root(left), root(right)))
        parent[b] = a

    groups = {}
    for record in records:
        for field in GROUP_FIELDS:
            value = getattr(record, field)
            if value is None:
                continue
            key = field, value
            union(record.record_id, groups.setdefault(key, record.record_id))
    for left, right in pairs.values():
        if left in parent and right in parent:
            union(left, right)
    return {member: root(member) for member in parent}


def check(records, pairs, assignment, *, rehearsal=False):
    allowed = "synthetic" if rehearsal else "approved"
    expected = {record.record_id for record in records if record.source_type == allowed}
    if set(assignment) != expected or any(value not in PARTITIONS for value in assignment.values()):
        raise SourceError("invalid_partition_membership")
    attached = defaultdict(set)
    for member, group in components([r for r in records if r.record_id in expected], pairs).items():
        attached[group].add(assignment[member])
    if any(len(partitions) > 1 for partitions in attached.values()):
        raise SourceError("group_leakage_detected")
    return {"component_count": len(attached), "cross_partition_components": 0,
            "assigned_records": len(expected), "partition_counts": dict(Counter(assignment.values()))}


def split(records, pairs, seed=42, *, rehearsal=False):
    members = [record for record in records if record.source_type == ("synthetic" if rehearsal else "approved")]
    groups = defaultdict(list)
    for member, group in components(members, pairs).items():
        groups[group].append(member)
    if len(groups) < len(PARTITIONS):
        return {}, {"status": "insufficient_independent_components", "component_count": len(groups),
                    "eligible_records": len(members), "assigned_records": 0, "partition_counts": {}}
    sizes = {name: 0 for name in PARTITIONS}
    assignment = {}
    ordered_groups = sorted(groups, key=lambda group: (-len(groups[group]),
                            sha256(f"{seed}:{group}".encode()).hexdigest()))
    for index, group in enumerate(ordered_groups):
        empty = [name for name in PARTITIONS if sizes[name] == 0]
        candidates = empty if len(empty) == len(ordered_groups) - index else PARTITIONS
        partition = max(candidates, key=lambda name: RATIOS[name] * len(members) - sizes[name])
        assignment.update({member: partition for member in groups[group]})
        sizes[partition] += len(groups[group])
    result = check(records, pairs, assignment, rehearsal=rehearsal)
    result.update(status="assigned", eligible_records=len(members))
    return dict(sorted(assignment.items())), result

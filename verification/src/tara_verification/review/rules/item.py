"""Facts from the item definition that the reference checks need.

The reviewer builds this index itself. It does not use injection/index.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .shapes import as_dict, as_id, as_list

# The ID that the generation pipeline gives an asset it found: the item, the
# function it was found from, and a number. The item definition does not list it.
_GENERATED = re.compile(r"(.+):asset:(.+):\d+")

# Kind of an ID -> the key that defines it in the item definition, for evidence.
ID_KEYS = {
    "asset": "asset_id",
    "damage": "damage_id",
    "component": "component_id",
    "interface": "interface_id",
    "connection": "connection_id",
}


@dataclass(frozen=True)
class ItemFacts:
    kinds: dict[str, str]                       # ID -> kind
    asset_damages: dict[str, tuple[str, ...]]   # asset ID -> its damage IDs
    asset_parent: dict[str, str]                # asset ID -> parent component ID
    asset_connections: dict[str, tuple[str, ...]]  # asset ID -> its connection IDs
    interface_endpoints: dict[str, tuple[str, ...]]  # interface ID -> component IDs
    item_id: str | None = None
    functions: frozenset[str] = frozenset()
    instances: dict[str, str] = field(default_factory=dict)  # instance ID -> component ID

    def kind(self, id_: object) -> str | None:
        """The kind of an ID, or None if it is not a defined ID (or not a string)."""
        return self.kinds.get(id_) if isinstance(id_, str) else None

    def id_key(self, id_: str) -> str:
        """The key that defines a defined ID in the item definition."""
        return "instance_id" if id_ in self.instances else ID_KEYS[self.kinds[id_]]


def generated_asset(id_: object) -> tuple[str, str] | None:
    """(item ID, function ID) named by a generated asset ID, or None."""
    m = _GENERATED.fullmatch(id_) if isinstance(id_, str) else None
    return (m[1], m[2]) if m else None


def item_facts(item: dict) -> ItemFacts:
    kinds: dict[str, str] = {}

    def add(id_, kind):
        if as_id(id_):
            kinds.setdefault(id_, kind)

    damages, parents, connections, endpoints = {}, {}, {}, {}
    for a in map(as_dict, as_list(item.get("assets"))):
        aid = as_id(a.get("asset_id"))
        add(aid, "asset")
        ids = [as_id(as_dict(d).get("damage_id")) for d in as_list(a.get("damage_scenarios"))]
        for d in ids:
            add(d, "damage")
        if aid:
            damages[aid] = tuple(d for d in ids if d)
            connections[aid] = tuple(c for c in map(as_id, as_list(a.get("associated_connections")))
                                     if c)
            if as_id(a.get("parent_component")):
                parents[aid] = a["parent_component"]
    for c in map(as_dict, as_list(item.get("components"))):
        add(c.get("component_id"), "component")
    # An instance, such as one of four wheel units, is a component too.
    instances: dict[str, str] = {}
    for c in map(as_dict, as_list(item.get("components"))):
        for i in map(as_dict, as_list(c.get("instances"))):
            iid = as_id(i.get("instance_id"))
            if iid and as_id(c.get("component_id")) and iid not in kinds:
                add(iid, "component")
                instances[iid] = c["component_id"]
    for i in map(as_dict, as_list(item.get("interfaces"))):
        iid = as_id(i.get("interface_id"))
        add(iid, "interface")
        if iid:
            endpoints[iid] = tuple(e for e in map(as_id, as_list(i.get("endpoints"))) if e)
    for c in map(as_dict, as_list(item.get("connections"))):
        add(c.get("connection_id"), "connection")
    head = as_dict(item.get("item_definition"))
    functions = frozenset(f for f in (as_id(as_dict(x).get("function_id"))
                                      for x in as_list(head.get("functions"))) if f)
    return ItemFacts(kinds, damages, parents, connections, endpoints,
                     as_id(head.get("item_id")), functions, instances)

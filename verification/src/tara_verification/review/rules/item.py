"""Facts from the item definition that the reference checks need.

The reviewer builds this index itself. It does not use injection/index.py.
"""

from __future__ import annotations

from dataclasses import dataclass

from .shapes import as_dict, as_id, as_list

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

    def kind(self, id_: object) -> str | None:
        """The kind of an ID, or None if it is not a defined ID (or not a string)."""
        return self.kinds.get(id_) if isinstance(id_, str) else None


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
    for i in map(as_dict, as_list(item.get("interfaces"))):
        iid = as_id(i.get("interface_id"))
        add(iid, "interface")
        if iid:
            endpoints[iid] = tuple(e for e in map(as_id, as_list(i.get("endpoints"))) if e)
    for c in map(as_dict, as_list(item.get("connections"))):
        add(c.get("connection_id"), "connection")
    return ItemFacts(kinds, damages, parents, connections, endpoints)

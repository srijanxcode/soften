"""
NetworkX Graph Builder — creates unified identity graph.
"""
import networkx as nx
from typing import List, Dict, Any, Tuple
from app.models.identity import UnifiedIdentity, GroupMembership, Platform


class IdentityGraphBuilder:
    """Builds a NetworkX directed graph representing identity relationships."""

    def __init__(self, identities: List[UnifiedIdentity], groups: List[GroupMembership]):
        self.identities = identities
        self.groups = groups
        self.graph = nx.DiGraph()
        self._build_graph()

    def _build_graph(self):
        """Build the complete identity graph."""
        # Add group nodes
        for g in self.groups:
            self.graph.add_node(g.group_id, type="group", label=g.group_name,
                                platform=g.platform.value, is_admin=g.is_admin_group)
            if g.parent_group:
                self.graph.add_edge(g.group_id, g.parent_group, relation="member_of")
            for perm in g.permissions:
                perm_id = f"perm_{g.platform.value}_{perm}".replace(" ", "_").replace(":", "_")
                self.graph.add_node(perm_id, type="permission", label=perm, platform=g.platform.value)
                self.graph.add_edge(g.group_id, perm_id, relation="grants")

        # Add identity & account nodes
        for identity in self.identities:
            self.graph.add_node(identity.identity_id, type="identity",
                                label=identity.display_name, email=identity.email,
                                department=identity.department, account_type=identity.account_type.value)
            for acct in identity.accounts:
                acct_node = f"{identity.identity_id}_{acct.platform.value}".replace(" ", "_")
                self.graph.add_node(acct_node, type="account", label=acct.username,
                                    platform=acct.platform.value, is_admin=acct.is_admin,
                                    status=acct.status.value)
                self.graph.add_edge(identity.identity_id, acct_node, relation="has_account")

                for role in acct.roles:
                    role_id = f"role_{acct.platform.value}_{role}".replace(" ", "_")
                    self.graph.add_node(role_id, type="role", label=role, platform=acct.platform.value)
                    self.graph.add_edge(acct_node, role_id, relation="has_role")

                for grp in acct.groups:
                    grp_matches = [g for g in self.groups if grp.lower() in g.group_name.lower() and g.platform == acct.platform]
                    for gm in grp_matches:
                        self.graph.add_edge(acct_node, gm.group_id, relation="member_of")

                for perm in acct.permissions:
                    perm_id = f"perm_{acct.platform.value}_{perm}".replace(" ", "_").replace(":", "_")
                    self.graph.add_node(perm_id, type="permission", label=perm, platform=acct.platform.value)
                    self.graph.add_edge(acct_node, perm_id, relation="has_permission")

    def get_effective_privileges(self, identity_id: str) -> List[str]:
        """Compute all effective privileges including inherited ones."""
        if identity_id not in self.graph:
            return []
        privileges = set()
        visited = set()
        queue = [identity_id]
        while queue:
            node = queue.pop(0)
            if node in visited:
                continue
            visited.add(node)
            data = self.graph.nodes.get(node, {})
            if data.get("type") in ("role", "permission"):
                privileges.add(data.get("label", node))
            if data.get("is_admin"):
                privileges.add(f"ADMIN:{data.get('platform', 'unknown')}")
            for successor in self.graph.successors(node):
                if successor not in visited:
                    queue.append(successor)
        return sorted(privileges)

    def find_hidden_admin_paths(self, identity_id: str) -> List[List[str]]:
        """Find paths from identity to admin nodes through nested groups."""
        if identity_id not in self.graph:
            return []
        admin_nodes = [n for n, d in self.graph.nodes(data=True) if d.get("is_admin")]
        paths = []
        for admin in admin_nodes:
            try:
                for path in nx.all_simple_paths(self.graph, identity_id, admin, cutoff=6):
                    if len(path) > 2:
                        labels = [self.graph.nodes[n].get("label", n) for n in path]
                        paths.append(labels)
            except nx.NetworkXError:
                continue
        return paths

    def get_subgraph_for_identity(self, identity_id: str, depth: int = 3) -> Dict[str, Any]:
        """Get ego graph around an identity for visualization."""
        if identity_id not in self.graph:
            return {"nodes": [], "edges": []}
        try:
            ego = nx.ego_graph(self.graph, identity_id, radius=depth)
        except nx.NetworkXError:
            return {"nodes": [], "edges": []}

        nodes = []
        for n, d in ego.nodes(data=True):
            nodes.append({"id": n, "type": d.get("type", "unknown"), "label": d.get("label", n),
                          "platform": d.get("platform", ""), "is_admin": d.get("is_admin", False)})
        edges = []
        for u, v, d in ego.edges(data=True):
            edges.append({"source": u, "target": v, "relation": d.get("relation", "")})
        return {"nodes": nodes, "edges": edges}

    def get_full_graph_summary(self) -> Dict[str, Any]:
        """Get a summary of the full graph for overview visualization."""
        type_counts = {}
        for _, d in self.graph.nodes(data=True):
            t = d.get("type", "unknown")
            type_counts[t] = type_counts.get(t, 0) + 1

        # Get top-level nodes for visualization (identities + their direct connections)
        nodes = []
        edges = []
        identity_nodes = [n for n, d in self.graph.nodes(data=True) if d.get("type") == "identity"]

        # Limit to first 50 identities for performance
        for ident in identity_nodes[:50]:
            d = self.graph.nodes[ident]
            nodes.append({"id": ident, "type": "identity", "label": d.get("label", ident),
                          "platform": "", "is_admin": False})
            for succ in self.graph.successors(ident):
                sd = self.graph.nodes.get(succ, {})
                nodes.append({"id": succ, "type": sd.get("type", "unknown"),
                              "label": sd.get("label", succ),
                              "platform": sd.get("platform", ""),
                              "is_admin": sd.get("is_admin", False)})
                ed = self.graph.edges.get((ident, succ), {})
                edges.append({"source": ident, "target": succ,
                              "relation": ed.get("relation", "")})

        # Deduplicate nodes
        seen = set()
        unique_nodes = []
        for n in nodes:
            if n["id"] not in seen:
                seen.add(n["id"])
                unique_nodes.append(n)

        return {
            "node_count": self.graph.number_of_nodes(),
            "edge_count": self.graph.number_of_edges(),
            "type_counts": type_counts,
            "nodes": unique_nodes,
            "edges": edges,
        }

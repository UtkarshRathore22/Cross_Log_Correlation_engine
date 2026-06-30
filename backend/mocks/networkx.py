class DiGraph:
    def __init__(self):
        self._nodes = {}
        self._edges = {}

    def add_node(self, node_id, **data):
        self._nodes[node_id] = data

    def has_node(self, node_id):
        return node_id in self._nodes

    def add_edge(self, src, dst, **data):
        if src not in self._nodes:
            self._nodes[src] = {}
        if dst not in self._nodes:
            self._nodes[dst] = {}
        self._edges[(src, dst)] = data

    def nodes(self, data=False):
        if data:
            return self._nodes.items()
        return self._nodes.keys()

    def edges(self, data=False):
        if data:
            return [(k[0], k[1], v) for k, v in self._edges.items()]
        return self._edges.keys()

    def has_edge(self, src, dst):
        return (src, dst) in self._edges

class NetworkXNoPath(Exception):
    pass

class NodeNotFound(Exception):
    pass

def shortest_path(graph, source, target):
    if source not in graph._nodes or target not in graph._nodes:
        raise NodeNotFound()
    if (source, target) in graph._edges:
        return [source, target]
    return []

def betweenness_centrality(graph):
    return {n: 0.1 for n in graph._nodes}

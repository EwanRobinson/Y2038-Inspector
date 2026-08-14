# Y2038 Inspector — passive PCAP analysis for OT Y2038 epoch-overflow exposure.
# Copyright (C) 2026 Ewan Robinson
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
modules/network_map.py
======================
Y2038 Inspector - Module 04: Network Map (passive)

This takes the IP-conversation tally that Module 03 builds while it scans a
capture and turns it into something you can actually look at and reason
about: a tree of subnets -> hosts -> the peers each host talked to, shown in
a child window, and exportable to formats you can feed straight into a
network-diagram tool.

Like everything else in the tool it's strictly passive - it only ever
describes traffic that was already captured. Nothing here talks to a host.

Why three export formats:
  * DOT  - Graphviz's language. ``dot -Tpng map.dot -o map.png`` (or any of
           the other Graphviz engines) renders an actual network diagram,
           which is usually what you're after. Ref [4].
  * JSON - the whole model, for scripting or importing elsewhere. Ref [5].
  * CSV  - a flat edge list, handy for a spreadsheet or for tools that eat
           edge lists (Gephi, etc.). Ref [6].

References:
    [1] ipaddress - subnet maths from a plain string:
        https://docs.python.org/3/library/ipaddress.html
    [2] tkinter.ttk Treeview - the hierarchical widget:
        https://docs.python.org/3/library/tkinter.ttk.html#treeview
    [3] tkinter.filedialog.asksaveasfilename - the save dialog:
        https://docs.python.org/3/library/tkinter.filedialog.html
    [4] Graphviz DOT language:
        https://graphviz.org/doc/info/lang.html
    [5] json - standard-library JSON encoder:
        https://docs.python.org/3/library/json.html
    [6] csv - standard-library CSV writer:
        https://docs.python.org/3/library/csv.html
    [7] tkinter Canvas - the drawing surface for the graph view:
        https://docs.python.org/3/library/tkinter.html
    [8] Canvas.postscript() - export the drawing to PostScript:
        https://tcl.tk/man/tcl8.6/TkCmd/canvas.htm#M-postscript

Author:  Ewan Robinson
Module:  04 - Network Map (passive)
Version: imported from y2038_inspector.VERSION
"""

import csv
import io
import ipaddress
import json
import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from y2038_inspector import TOOL_NAME, VERSION
except ModuleNotFoundError:
    VERSION   = "0.12.8"
    TOOL_NAME = "Y2038 Inspector"


# Palette kept in step with the rest of the GUI's dark-terminal look.
_COLOURS = {
    "bg":     "#0d1117",
    "mid":    "#161b22",
    "fg":     "#c9d1d9",
    "accent": "#00CC66",
    "dim":    "#484f58",
}


def _subnet_of(ip: str) -> str:
    """
    Group an address into a sensible parent network for the tree.

    IPv4 collapses to its /24, IPv6 to its /64 - those are the granularities
    people usually mean by "which segment is this on". Anything unparseable
    (shouldn't happen, but captures are captures) lands under "unknown".
    Ref [1].
    """
    try:
        addr = ipaddress.ip_address(ip)
        prefix = 24 if addr.version == 4 else 64
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        return "unknown"


@dataclass
class Edge:
    """One conversation between two endpoints (direction-independent)."""
    a:         str
    b:         str
    transport: str
    dports:    List[int] = field(default_factory=list)
    protocols: List[str] = field(default_factory=list)
    packets:   int = 0

    def label(self) -> str:
        """Short human label used on diagram edges and in the tree."""
        bits = [self.transport or "?"]
        if self.dports:
            shown = ", ".join(str(p) for p in self.dports[:4])
            if len(self.dports) > 4:
                shown += ", …"
            bits.append(f"dport {shown}")
        if self.protocols:
            bits.append("/".join(self.protocols))
        bits.append(f"{self.packets:,} pkts")
        return " · ".join(bits)


@dataclass
class Host:
    """A single IP and a little of what we learned about it."""
    ip:        str
    subnet:    str
    peers:     set = field(default_factory=set)
    protocols: set = field(default_factory=set)
    packets:   int = 0


class NetworkMap:
    """
    The model: a set of hosts, the edges between them, and the subnet
    grouping. Built from ProtocolEngine.conversation_tally(); knows how to
    render itself to DOT/JSON/CSV reducing the pain.
    """

    def __init__(self, hosts: Dict[str, Host], edges: List[Edge]) -> None:
        self.hosts = hosts
        self.edges = edges

    # -- construction ------------------------------------------------------

    @classmethod
    def from_tally(cls, tally: List[dict]) -> "NetworkMap":
        """Fold the engine's conversation list into hosts + edges."""
        hosts: Dict[str, Host] = {}
        edges: List[Edge] = []

        def host(ip: str) -> Host:
            h = hosts.get(ip)
            if h is None:
                h = Host(ip=ip, subnet=_subnet_of(ip))
                hosts[ip] = h
            return h

        for conv in tally:
            a, b = conv["a"], conv["b"]
            ha, hb = host(a), host(b)
            ha.peers.add(b)
            hb.peers.add(a)
            ha.packets += conv["packets"]
            if a != b:
                hb.packets += conv["packets"]
            for proto in conv.get("protocols", []):
                ha.protocols.add(proto)
                hb.protocols.add(proto)
            edges.append(Edge(
                a=a, b=b,
                transport=conv.get("transport", "?"),
                dports=list(conv.get("dports", [])),
                protocols=list(conv.get("protocols", [])),
                packets=conv.get("packets", 0),
            ))

        return cls(hosts, edges)

    def is_empty(self) -> bool:
        return not self.hosts

    def subnets(self) -> Dict[str, List[str]]:
        """Map each subnet to its sorted list of host IPs (for the tree)."""
        grouped: Dict[str, List[str]] = {}
        for ip, h in self.hosts.items():
            grouped.setdefault(h.subnet, []).append(ip)
        for ips in grouped.values():
            # Sort numerically where we can, so .2 comes before .10.
            ips.sort(key=lambda s: _sort_key(s))
        return dict(sorted(grouped.items()))

    def edges_for(self, ip: str) -> List[Edge]:
        """Every edge touching ``ip`` (this host is one of the endpoints)."""
        return [e for e in self.edges if ip in (e.a, e.b)]

    # -- exporters ---------------------------------------------------------

    def to_dot(self) -> str:
        """
        Render an undirected Graphviz graph: hosts are nodes, grouped into a
        cluster per subnet, and each conversation is one edge carrying a
        label. Conversations are already direction-independent, hence the
        undirected ``graph`` / ``--``. Ref [4].
        """
        out = [
            "// Generated by " + TOOL_NAME + " v" + VERSION + " (passive).",
            "// Render with:  dot -Tpng this.dot -o map.png",
            "graph network {",
            "  graph [rankdir=LR, fontname=\"Courier\"];",
            "  node  [shape=box, fontname=\"Courier\", fontsize=10];",
            "  edge  [fontname=\"Courier\", fontsize=8];",
        ]
        for i, (subnet, ips) in enumerate(self.subnets().items()):
            out.append(f"  subgraph cluster_{i} {{")
            out.append(f"    label=\"{subnet}\"; color=\"#888888\";")
            for ip in ips:
                out.append(f"    \"{ip}\";")
            out.append("  }")
        for e in self.edges:
            out.append(f"  \"{e.a}\" -- \"{e.b}\" [label=\"{_dot_escape(e.label())}\"];")
        out.append("}")
        return "\n".join(out)

    def to_json(self) -> str:
        """The whole model as JSON (sets become sorted lists). Ref [5]."""
        payload = {
            "tool":    f"{TOOL_NAME} v{VERSION}",
            "hosts": [
                {
                    "ip":        h.ip,
                    "subnet":    h.subnet,
                    "packets":   h.packets,
                    "peers":     sorted(h.peers, key=_sort_key),
                    "protocols": sorted(h.protocols),
                }
                for h in sorted(self.hosts.values(), key=lambda x: _sort_key(x.ip))
            ],
            "edges": [
                {
                    "a": e.a, "b": e.b, "transport": e.transport,
                    "dports": e.dports, "protocols": e.protocols,
                    "packets": e.packets,
                }
                for e in self.edges
            ],
        }
        return json.dumps(payload, indent=2)

    def to_csv(self) -> str:
        """A flat edge list, one conversation per row. Ref [6]."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            ["source", "destination", "transport",
             "dest_ports", "protocols", "packets"]
        )
        for e in self.edges:
            writer.writerow([
                e.a, e.b, e.transport,
                " ".join(str(p) for p in e.dports),
                " ".join(e.protocols),
                e.packets,
            ])
        return buf.getvalue()


def _dot_escape(text: str) -> str:
    """Quote-safe text for a DOT label. Ref [4]."""
    return text.replace("\\", "\\\\").replace("\"", "\\\"")


def _sort_key(ip: str):
    """Sort IPs numerically when possible, else fall back to plain text."""
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


# ---------------------------------------------------------------------------
# Graph layout
# ---------------------------------------------------------------------------
#
# Kept deliberately dependency-free: we don't want to require Graphviz just to
# see a picture in the app (DOT export is there for when you want the polished
# render). The layout is a simple clustered one - each subnet becomes a box,
# its hosts sit on a ring inside that box, and the boxes tile across a grid.
# It won't win a graph-drawing prize, but it shows the hierarchy (which hosts
# share a segment) and every conversation as an edge, which is the point.
#
# This function is pure - it does no drawing - so it can be unit-tested with
# no display attached. The canvas widget below just renders what it returns.

def compute_layout(
    net_map: "NetworkMap",
    node_r: int = 16,
    cell_pad: int = 46,
) -> Tuple[Dict[str, Tuple[float, float]], list, Tuple[float, float]]:
    """
    Work out where every host and subnet box goes.

    Returns
    -------
    (positions, boxes, size)
        positions : {ip: (x, y)} centre of each host node
        boxes     : [(subnet, x0, y0, side)] subnet cluster squares
        size      : (width, height) of the whole drawing, for the scrollregion
    """
    subnets = net_map.subnets()
    if not subnets:
        return {}, [], (200.0, 120.0)

    # Size each cluster from its host count: a ring big enough that nodes
    # don't overlap, plus room for labels.
    sized = []
    for subnet, ips in subnets.items():
        k = len(ips)
        if k <= 1:
            ring, side = 0.0, 150.0
        else:
            ring = max(60.0, (node_r * 2.8 * k) / (2 * math.pi))
            side = 2 * ring + 4 * node_r + 54
        sized.append((subnet, ips, ring, side))

    cols = max(1, int(math.ceil(math.sqrt(len(sized)))))

    positions: Dict[str, Tuple[float, float]] = {}
    boxes: list = []
    x = float(cell_pad)
    y = float(cell_pad)
    row_h = 0.0
    col = 0
    max_x = 0.0

    for subnet, ips, ring, side in sized:
        if col == cols:                       # wrap to the next row of clusters
            col = 0
            x = float(cell_pad)
            y += row_h + cell_pad
            row_h = 0.0

        cx, cy = x + side / 2, y + side / 2
        boxes.append((subnet, x, y, side))

        k = len(ips)
        if k == 1:
            positions[ips[0]] = (cx, cy)
        else:
            # Lay the hosts evenly round the ring, starting at the top.
            for i, ip in enumerate(ips):
                ang = (2 * math.pi * i / k) - (math.pi / 2)
                positions[ip] = (cx + ring * math.cos(ang),
                                 cy + ring * math.sin(ang))

        x += side + cell_pad
        row_h = max(row_h, side)
        col += 1
        max_x = max(max_x, x)

    width = max_x + cell_pad
    height = y + row_h + cell_pad
    return positions, boxes, (width, height)


def _edge_width(packets: int) -> int:
    """Thicker line for busier conversations - a gentle log scale."""
    return 1 + min(5, int(math.log10(packets + 1)))


# ---------------------------------------------------------------------------
# Child window
# ---------------------------------------------------------------------------

class NetworkGraphCanvas(ttk.Frame):
    """
    A scrollable node-link drawing of the map on a plain tkinter Canvas.

    Hosts are nodes (green when an OT protocol was recognised on them),
    conversations are edges (green and labelled when OT, grey otherwise),
    and each subnet is a dashed box around its hosts so you can see the
    hierarchy at a glance. No Graphviz required just to look at it - the DOT
    export is there when you want the polished render instead.

    References
    ----------
    [2] ttk widgets:         https://docs.python.org/3/library/tkinter.ttk.html
    [7] tkinter Canvas:      https://docs.python.org/3/library/tkinter.html
    [8] Canvas.postscript():
        https://tcl.tk/man/tcl8.6/TkCmd/canvas.htm#M-postscript
    """

    NODE_R = 16

    def __init__(self, parent, net_map: "NetworkMap") -> None:
        super().__init__(parent)
        self.net_map = net_map
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        self.canvas = tk.Canvas(self, bg=_COLOURS["bg"], highlightthickness=0)
        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.canvas.xview)
        vsb = ttk.Scrollbar(self, orient="vertical",   command=self.canvas.yview)
        self.canvas.configure(xscrollcommand=hsb.set, yscrollcommand=vsb.set)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        self._draw()

    def _draw(self) -> None:
        """Lay the graph out (pure) then paint it (Canvas item per shape)."""
        positions, boxes, (w, h) = compute_layout(self.net_map, self.NODE_R)
        c = self.canvas

        if not positions:
            c.create_text(20, 20, anchor="nw", fill=_COLOURS["fg"],
                          font=("Courier New", 10),
                          text="(no IP traffic in this capture)")
            return

        # Subnet boxes first, so the hosts and edges sit on top of them.
        for subnet, x0, y0, side in boxes:
            c.create_rectangle(x0, y0, x0 + side, y0 + side,
                               outline=_COLOURS["dim"], dash=(3, 3))
            c.create_text(x0 + 8, y0 + 6, anchor="nw", fill=_COLOURS["dim"],
                          font=("Courier New", 9, "bold"), text=subnet)

        # Edges. OT conversations are highlighted and carry a protocol label.
        for e in self.net_map.edges:
            if e.a not in positions or e.b not in positions:
                continue
            x1, y1 = positions[e.a]
            x2, y2 = positions[e.b]
            ot = bool(e.protocols)
            c.create_line(x1, y1, x2, y2,
                          fill=_COLOURS["accent"] if ot else "#3a4250",
                          width=_edge_width(e.packets))
            if ot:
                c.create_text((x1 + x2) / 2, (y1 + y2) / 2,
                              fill=_COLOURS["accent"], font=("Courier New", 7),
                              text="/".join(e.protocols))

        # Nodes on top of everything, with the IP printed underneath.
        r = self.NODE_R
        for ip, (x, y) in positions.items():
            host = self.net_map.hosts[ip]
            ot = bool(host.protocols)
            c.create_oval(x - r, y - r, x + r, y + r,
                          fill="#10331f" if ot else _COLOURS["mid"],
                          outline=_COLOURS["accent"] if ot else _COLOURS["dim"],
                          width=2)
            c.create_text(x, y + r + 8, fill=_COLOURS["fg"],
                          font=("Courier New", 7), text=ip)

        c.configure(scrollregion=(0, 0, w, h))

    def save_postscript(self, dest: str) -> None:
        """Write the current drawing to a PostScript file. Ref [8]."""
        self.canvas.update_idletasks()
        bbox = self.canvas.bbox("all")
        if bbox:
            self.canvas.postscript(file=dest, x=bbox[0], y=bbox[1],
                                   width=bbox[2] - bbox[0],
                                   height=bbox[3] - bbox[1])
        else:
            self.canvas.postscript(file=dest)


class NetworkMapWindow(tk.Toplevel):
    """
    A child window showing the map as a subnet -> host -> peer tree, with
    buttons to export DOT/JSON/CSV. Built on ttk.Treeview. Ref [2], [3].
    """

    def __init__(self, parent, net_map: NetworkMap) -> None:
        super().__init__(parent)
        self.net_map = net_map
        self.title(f"Network Map – {TOOL_NAME}")
        self.configure(bg=_COLOURS["bg"])
        self.geometry("760x600")
        self.minsize(520, 380)
        self._build()
        self.transient(parent)
        self.focus_set()
        # Keep the window in front of the main app so it can't be lost behind it.
        try:
            self.lift()
            self.attributes("-topmost", True)
            self.after(400, lambda: self.attributes("-topmost", False))
        except Exception:                              # noqa: BLE001
            pass
        self.bind("<Escape>", lambda _e: self.destroy())

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        host_n = len(self.net_map.hosts)
        edge_n = len(self.net_map.edges)
        net_n = len(self.net_map.subnets())
        tk.Label(
            self,
            text=(f"  {host_n} host(s) · {edge_n} conversation(s) · "
                  f"{net_n} subnet(s)."),
            bg=_COLOURS["mid"], fg=_COLOURS["accent"],
            font=("Courier New", 10, "bold"), anchor="w", padx=10, pady=8,
        ).grid(row=0, column=0, sticky="ew")

        # Two views of the same data: a tree for the detail, a graph for the
        # shape. ttk.Notebook gives us the tabs. Ref [2].
        nb = ttk.Notebook(self)
        nb.grid(row=1, column=0, sticky="nsew", padx=8, pady=(6, 4))

        tree_tab = ttk.Frame(nb)
        graph_tab = ttk.Frame(nb)
        nb.add(tree_tab, text="  Hierarchy  ")
        nb.add(graph_tab, text="  Graph  ")
        self._build_tree_tab(tree_tab)
        self._build_graph_tab(graph_tab)

        # Shared export bar - the model exports apply to either view.
        bar = tk.Frame(self, bg=_COLOURS["bg"])
        bar.grid(row=2, column=0, sticky="ew", padx=8, pady=(2, 8))
        ttk.Button(bar, text="Export DOT (Graphviz)…",
                   command=self._export_dot).grid(row=0, column=0, padx=(0, 6))
        ttk.Button(bar, text="Export JSON…",
                   command=self._export_json).grid(row=0, column=1, padx=6)
        ttk.Button(bar, text="Export CSV…",
                   command=self._export_csv).grid(row=0, column=2, padx=6)
        ttk.Button(bar, text="Close",
                   command=self.destroy).grid(row=0, column=4, padx=(6, 0))
        bar.columnconfigure(3, weight=1)   # push Close to the right

    def _build_tree_tab(self, parent) -> None:
        """The subnet → host → peer tree (the detailed view). Ref [2]."""
        parent.rowconfigure(0, weight=1)
        parent.columnconfigure(0, weight=1)

        tree = ttk.Treeview(parent, columns=("detail", "packets"),
                            show="tree headings")
        tree.heading("#0",      text="Subnet / Host / Peer")
        tree.heading("detail",  text="Detail")
        tree.heading("packets", text="Packets")
        tree.column("#0",      width=260, anchor="w", minwidth=160)
        tree.column("detail",  width=380, anchor="w", minwidth=160)
        tree.column("packets", width=90,  anchor="e", minwidth=60)

        vsb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        self._populate(tree)

    def _build_graph_tab(self, parent) -> None:
        """The node-link drawing, a one-line legend, and a PostScript export."""
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        tk.Label(
            parent,
            text=("  green = OT protocol recognised      "
                  "grey = other IP traffic      "
                  "dashed box = subnet      thicker line = busier"),
            bg=_COLOURS["bg"], fg=_COLOURS["dim"],
            font=("Courier New", 8), anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=2, pady=(2, 2))

        self._graph = NetworkGraphCanvas(parent, self.net_map)
        self._graph.grid(row=1, column=0, sticky="nsew")

        gbar = tk.Frame(parent, bg=_COLOURS["bg"])
        gbar.grid(row=2, column=0, sticky="ew", pady=(4, 0))
        ttk.Button(gbar, text="Save graph (PostScript)…",
                   command=self._export_ps).grid(row=0, column=0, sticky="w")

    def _export_ps(self) -> None:
        """
        Save the rendered graph to PostScript.

        Tk's Canvas exports PostScript directly (no extra library); convert
        it to PDF/PNG afterwards with ps2pdf or ImageMagick if you want.
        Ref [8].
        """
        dest = filedialog.asksaveasfilename(
            title="Save network graph as PostScript",
            defaultextension=".ps",
            filetypes=[("PostScript", "*.ps"), ("All files", "*.*")],
            parent=self)
        if not dest:
            return
        try:
            self._graph.save_postscript(dest)
            messagebox.showinfo(
                "Network Map",
                f"Graph saved to:\n{dest}\n\n"
                "Convert with e.g.  ps2pdf  or  ImageMagick 'convert'.",
            parent=self)
        except Exception as exc:                      # noqa: BLE001
            messagebox.showerror("Network Map", f"Could not save graph:\n{exc}",
            parent=self)

    def _populate(self, tree: ttk.Treeview) -> None:
        """Subnet nodes, then host nodes, then one child per conversation."""
        if self.net_map.is_empty():
            tree.insert("", "end", text="(no IP traffic in this capture)",
                        values=("", ""))
            return

        for subnet, ips in self.net_map.subnets().items():
            sub_id = tree.insert(
                "", "end", text=subnet, open=True,
                values=(f"{len(ips)} host(s)", ""),
            )
            for ip in ips:
                host = self.net_map.hosts[ip]
                protos = ", ".join(sorted(host.protocols)) or "—"
                host_id = tree.insert(
                    sub_id, "end", text=ip, open=False,
                    values=(f"{len(host.peers)} peer(s) · {protos}",
                            f"{host.packets:,}"),
                )
                for edge in self.net_map.edges_for(ip):
                    peer = edge.b if edge.a == ip else edge.a
                    tree.insert(
                        host_id, "end", text=f"↔ {peer}",
                        values=(edge.label(), f"{edge.packets:,}"),
                    )

    # -- export handlers ---------------------------------------------------

    def _save(self, content: str, title: str, default_ext: str,
              patterns: list) -> None:
        """Common save path - ask for a filename, write text, report. Ref [3]."""
        dest = filedialog.asksaveasfilename(
            title=title, defaultextension=default_ext,
            filetypes=patterns,
            parent=self)
        if not dest:
            return   # user thought better of it
        try:
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(content)
            messagebox.showinfo("Network Map", f"Saved to:\n{dest}",
            parent=self)
        except OSError as exc:
            messagebox.showerror("Network Map", f"Could not write file:\n{exc}",
            parent=self)

    def _export_dot(self) -> None:
        self._save(self.net_map.to_dot(), "Export network map as Graphviz DOT",
                   ".dot", [("Graphviz DOT", "*.dot *.gv"), ("All files", "*.*")])

    def _export_json(self) -> None:
        self._save(self.net_map.to_json(), "Export network map as JSON",
                   ".json", [("JSON", "*.json"), ("All files", "*.*")])

    def _export_csv(self) -> None:
        self._save(self.net_map.to_csv(), "Export network map as CSV edge list",
                   ".csv", [("CSV", "*.csv"), ("All files", "*.*")])

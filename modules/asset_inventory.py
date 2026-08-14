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
modules/asset_inventory.py
==========================
Y2038 Inspector - Module 06: Asset Inventory (passive)

A capture says more than "who talked to whom". From the ports a host serves,
the OT protocols it speaks, and the bytes inside those packets, you can make a
decent passive guess at *what each device is* - PLC, RTU, building controller,
SCADA master - and pull out identifying details (Modbus unit IDs, function
codes, any printable name/vendor strings). That's an asset inventory, built
without sending a single probe.

Everything here is inference from observed traffic, so it's labelled as such:
a "likely" device type, the evidence it rests on, and the raw identifiers so
you can confirm. The data comes from the protocol engine's host_inventory():
per host, the well-known ports it serves vs. uses, its peers, the recognised
protocols, and a few sampled payloads for string/identifier extraction.

References:
    [1] Modbus function codes / MBAP unit identifier:
        https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf
    [2] ttk widgets (the inventory window):
        https://docs.python.org/3/library/tkinter.ttk.html
    [3] csv / json (export):
        https://docs.python.org/3/library/csv.html
        https://docs.python.org/3/library/json.html

Author:  Ewan Robinson
Module:  06 - Asset Inventory
Version: imported from y2038_inspector.VERSION
"""

import csv
import io
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except Exception:                                  # noqa: BLE001
    tk = None

try:
    from y2038_inspector import VERSION
except ModuleNotFoundError:
    VERSION = "0.12.8"


# ---------------------------------------------------------------------------
# Reference tables
# ---------------------------------------------------------------------------

PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    102: "S7comm", 123: "NTP", 161: "SNMP", 443: "HTTPS", 502: "Modbus",
    20000: "DNP3", 34964: "PROFINET", 44818: "EtherNet/IP", 47808: "BACnet",
}

# Likely device type for a host that *serves* an OT protocol.
DEVICE_TYPE = {
    "Modbus/TCP":   "PLC / RTU (Modbus server)",
    "S7comm":       "Siemens S7 PLC",
    "DNP3/TCP":     "RTU / IED (DNP3 outstation)",
    "BACnet/IP":    "Building controller or HVAC (BACnet device)",
    "PROFINET/IP":  "PROFINET IO device",
}

MODBUS_FC = {
    1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers",
    4: "Read Input Registers", 5: "Write Single Coil", 6: "Write Single Register",
    15: "Write Multiple Coils", 16: "Write Multiple Registers",
    23: "Read/Write Multiple Registers",
}
_MODBUS_WRITE_FC = {5, 6, 15, 16, 22, 23}

_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")


# ---------------------------------------------------------------------------
# Inference
# ---------------------------------------------------------------------------

def _service_name(port: int) -> str:
    return f"{port}/{PORT_NAMES.get(port, '?')}"


def _extract_identifiers(samples: List[tuple]) -> dict:
    """
    Pull identifiers out of a host's sampled payloads.

    Currently: Modbus unit IDs and function codes (which also tell us whether
    the device is being written to, i.e. controllable), plus any printable
    strings (often a device/vendor name) from payloads of any protocol.
    """
    unit_ids: set = set()
    functions: set = set()
    writable = False
    strings: set = set()

    for protocol, payload in samples or []:
        # Printable strings - works for any protocol, often a device name.
        for m in _ASCII_RUN.findall(payload)[:6]:
            s = m.decode("ascii", "ignore").strip()
            if len(s) >= 4 and not s.isdigit():
                strings.add(s)

        # Modbus identifiers from the MBAP + PDU.
        if protocol == "Modbus/TCP" and len(payload) >= 8 and payload[2:4] == b"\x00\x00":
            unit_ids.add(payload[6])
            fc = payload[7] & 0x7F                  # mask the exception bit
            if fc in MODBUS_FC:
                functions.add(fc)
                if fc in _MODBUS_WRITE_FC:
                    writable = True

    return {
        "unit_ids": sorted(unit_ids),
        "functions": sorted(functions),
        "writable": writable,
        "strings": sorted(strings)[:8],
    }


@dataclass
class Asset:
    """One inferred network asset."""
    ip:          str
    role:        str
    device_type: str
    protocols:   List[str]
    services:    List[str]
    peers:       int
    packets:     int
    identifiers: dict = field(default_factory=dict)
    evidence:    List[str] = field(default_factory=list)


def build_inventory(hosts: Dict[str, dict]) -> List[Asset]:
    """
    Turn the engine's host_inventory() into a list of inferred Assets.

    Parameters
    ----------
    hosts : dict
        {ip: {served, used, protocols, peers, packets, samples}}
    """
    assets: List[Asset] = []

    for ip, h in sorted(hosts.items()):
        served    = h.get("served", [])
        used      = h.get("used", [])
        protocols = h.get("protocols", [])
        ot_served = [p for p in served if p in PORT_NAMES and PORT_NAMES[p] in
                     ("Modbus", "S7comm", "DNP3", "BACnet", "PROFINET", "EtherNet/IP")]
        ot_used   = [p for p in used if p in PORT_NAMES and PORT_NAMES[p] in
                     ("Modbus", "S7comm", "DNP3", "BACnet", "PROFINET", "EtherNet/IP")]

        ids = _extract_identifiers(h.get("samples", []))
        evidence: List[str] = []

        # ----- role -----
        if protocols or ot_served:
            role = "OT device / server"
        elif ot_used:
            role = "OT master / client (SCADA / HMI / poller)"
        elif served:
            role = "Server / service host"
        else:
            role = "Host / endpoint"

        # ----- device type -----
        if protocols:
            device_type = ", ".join(DEVICE_TYPE.get(p, p) for p in protocols)
            evidence.append(f"Speaks {', '.join(protocols)} as a server.")
        elif ot_served:
            names = ", ".join(sorted({PORT_NAMES[p] for p in ot_served}))
            device_type = f"Likely OT device (serves {names})"
            evidence.append(f"Serves OT port(s): {', '.join(_service_name(p) for p in ot_served)}.")
        elif ot_used:
            names = ", ".join(sorted({PORT_NAMES[p] for p in ot_used}))
            device_type = f"Likely master/HMI (polls {names})"
            evidence.append(f"Connects out to OT port(s): {', '.join(_service_name(p) for p in ot_used)}.")
        else:
            device_type = "Unknown"

        # ----- services -----
        services = [_service_name(p) for p in served]

        # ----- identifier evidence -----
        if ids["unit_ids"]:
            evidence.append("Modbus unit ID(s): " +
                            ", ".join(str(u) for u in ids["unit_ids"]) + ".")
        if ids["functions"]:
            fnames = ", ".join(MODBUS_FC[f] for f in ids["functions"])
            evidence.append(f"Modbus functions seen: {fnames}.")
        if ids["writable"]:
            evidence.append("Write functions observed → device is being "
                            "commanded/controlled (not just polled).")
        if ids["strings"]:
            evidence.append("Strings in payload: " +
                            "; ".join(ids["strings"][:5]) + ".")

        assets.append(Asset(
            ip=ip, role=role, device_type=device_type,
            protocols=list(protocols), services=services,
            peers=len(h.get("peers", [])), packets=h.get("packets", 0),
            identifiers=ids, evidence=evidence,
        ))

    # Most interesting first: OT devices, then masters, then the rest.
    order = {"OT device / server": 0,
             "OT master / client (SCADA / HMI / poller)": 1,
             "Server / service host": 2, "Host / endpoint": 3}
    assets.sort(key=lambda a: (order.get(a.role, 9), a.ip))
    return assets


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def to_csv(assets: List[Asset]) -> str:
    """CSV with one row per asset. Ref [3]."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "role", "device_type", "protocols", "services",
                "unit_ids", "modbus_functions", "writable", "strings",
                "peers", "packets"])
    for a in assets:
        w.writerow([
            a.ip, a.role, a.device_type,
            " ".join(a.protocols), " ".join(a.services),
            " ".join(str(u) for u in a.identifiers.get("unit_ids", [])),
            " ".join(MODBUS_FC.get(f, str(f)) for f in a.identifiers.get("functions", [])),
            "yes" if a.identifiers.get("writable") else "",
            " | ".join(a.identifiers.get("strings", [])),
            a.peers, a.packets,
        ])
    return buf.getvalue()


def to_json(assets: List[Asset]) -> str:
    """JSON list of assets. Ref [3]."""
    return json.dumps([{
        "ip": a.ip, "role": a.role, "device_type": a.device_type,
        "protocols": a.protocols, "services": a.services,
        "identifiers": a.identifiers, "peers": a.peers,
        "packets": a.packets, "evidence": a.evidence,
    } for a in assets], indent=2)


# ---------------------------------------------------------------------------
# Child window
# ---------------------------------------------------------------------------

if tk is not None:

    _COLOURS = {
        "bg": "#0d1117", "mid": "#161b22", "fg": "#c9d1d9",
        "accent": "#3fb950", "dim": "#6e7681", "ot": "#58a6ff",
    }

    class AssetInventoryWindow(tk.Toplevel):
        """A sortable table of inferred assets, with detail + CSV/JSON export."""

        def __init__(self, parent, assets: List[Asset]) -> None:
            super().__init__(parent)
            self.assets = assets
            self.title("Asset Inventory (passive)")
            self.configure(bg=_COLOURS["bg"])
            self.geometry("960x560")
            self.minsize(640, 360)
            self._build()
            self.transient(parent)
            # Keep in front of the main app so it can't be sent behind it.
            try:
                self.lift()
                self.focus_set()
                self.attributes("-topmost", True)
                self.after(400, lambda: self.attributes("-topmost", False))
            except Exception:                          # noqa: BLE001
                pass
            self.bind("<Escape>", lambda _e: self.destroy())

        def _build(self) -> None:
            self.columnconfigure(0, weight=1)
            self.rowconfigure(1, weight=1)

            ot = sum(1 for a in self.assets if a.role.startswith("OT"))
            tk.Label(
                self,
                text=(f"  {len(self.assets)} host(s), {ot} OT asset(s).  "
                      "Inferred passively from traffic — confirm before relying on it.  "
                      "Double-click a row for detail."),
                bg=_COLOURS["mid"], fg=_COLOURS["accent"],
                font=("Courier New", 10, "bold"), anchor="w", padx=10, pady=8,
            ).grid(row=0, column=0, sticky="ew")

            wrap = ttk.Frame(self)
            wrap.grid(row=1, column=0, sticky="nsew", padx=8, pady=(6, 4))
            wrap.rowconfigure(0, weight=1)
            wrap.columnconfigure(0, weight=1)

            cols = ("role", "type", "protocols", "services", "ids")
            tree = ttk.Treeview(wrap, columns=cols, show="tree headings")
            tree.heading("#0", text="IP address")
            tree.heading("role", text="Role")
            tree.heading("type", text="Likely type")
            tree.heading("protocols", text="Protocols")
            tree.heading("services", text="Services")
            tree.heading("ids", text="Identifiers")
            tree.column("#0", width=130, minwidth=110, anchor="w")
            tree.column("role", width=160, minwidth=110, anchor="w")
            tree.column("type", width=210, minwidth=120, anchor="w")
            tree.column("protocols", width=130, minwidth=90, anchor="w")
            tree.column("services", width=140, minwidth=90, anchor="w")
            tree.column("ids", width=150, minwidth=90, anchor="w")

            for a in self.assets:
                ids = []
                if a.identifiers.get("unit_ids"):
                    ids.append("unit " + ",".join(str(u) for u in a.identifiers["unit_ids"]))
                if a.identifiers.get("writable"):
                    ids.append("writable")
                if a.identifiers.get("strings"):
                    ids.append(a.identifiers["strings"][0])
                tree.insert(
                    "", "end", iid=a.ip, text=a.ip,
                    values=(a.role, a.device_type, " ".join(a.protocols),
                            " ".join(a.services), "; ".join(ids)),
                )

            vsb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
            tree.configure(yscrollcommand=vsb.set)
            tree.grid(row=0, column=0, sticky="nsew")
            vsb.grid(row=0, column=1, sticky="ns")
            tree.bind("<Double-1>", self._on_detail)
            self._tree = tree

            bar = tk.Frame(self, bg=_COLOURS["bg"])
            bar.grid(row=2, column=0, sticky="ew", padx=8, pady=(2, 8))
            ttk.Button(bar, text="Export CSV…",
                       command=self._export_csv).grid(row=0, column=0, padx=(0, 6))
            ttk.Button(bar, text="Export JSON…",
                       command=self._export_json).grid(row=0, column=1, padx=6)
            ttk.Button(bar, text="Close",
                       command=self.destroy).grid(row=0, column=3, padx=(6, 0))
            bar.columnconfigure(2, weight=1)

        def _on_detail(self, event) -> None:
            ip = self._tree.identify_row(event.y)
            asset = next((a for a in self.assets if a.ip == ip), None)
            if asset is None:
                return
            win = tk.Toplevel(self)
            win.title(f"Asset – {ip}")
            win.configure(bg=_COLOURS["bg"])
            win.geometry("560x420")
            try:
                win.transient(self)
                win.lift()
                win.attributes("-topmost", True)
                win.after(400, lambda: win.attributes("-topmost", False))
            except Exception:                          # noqa: BLE001
                pass
            txt = tk.Text(win, bg=_COLOURS["bg"], fg=_COLOURS["fg"],
                          font=("Courier New", 9), wrap="word", bd=0)
            txt.pack(fill="both", expand=True, padx=8, pady=8)
            txt.insert("end", f"{ip}\n{'=' * len(ip)}\n\n")
            txt.insert("end", f"Role         : {asset.role}\n")
            txt.insert("end", f"Likely type  : {asset.device_type}\n")
            txt.insert("end", f"Protocols    : {', '.join(asset.protocols) or '—'}\n")
            txt.insert("end", f"Services     : {', '.join(asset.services) or '—'}\n")
            txt.insert("end", f"Peers        : {asset.peers}\n")
            txt.insert("end", f"Packets      : {asset.packets:,}\n\n")
            txt.insert("end", "EVIDENCE / REASONING\n\n")
            for line in asset.evidence:
                txt.insert("end", f"  • {line}\n")
            if asset.identifiers.get("strings"):
                txt.insert("end", "\nPAYLOAD STRINGS\n\n")
                for s in asset.identifiers["strings"]:
                    txt.insert("end", f"  • {s}\n")
            txt.configure(state="disabled")

        def _export(self, text: str, default_ext: str, types) -> None:
            dest = filedialog.asksaveasfilename(
                title="Export asset inventory",
                defaultextension=default_ext, filetypes=types,
            parent=self)
            if not dest:
                return
            try:
                with open(dest, "w", encoding="utf-8", newline="") as fh:
                    fh.write(text)
                messagebox.showinfo("Asset Inventory", f"Saved to:\n{dest}",
            parent=self)
            except Exception as exc:                 # noqa: BLE001
                messagebox.showerror("Asset Inventory", f"Could not save:\n{exc}",
            parent=self)

        def _export_csv(self) -> None:
            self._export(to_csv(self.assets), ".csv",
                         [("CSV", "*.csv"), ("All files", "*.*")])

        def _export_json(self) -> None:
            self._export(to_json(self.assets), ".json",
                         [("JSON", "*.json"), ("All files", "*.*")])

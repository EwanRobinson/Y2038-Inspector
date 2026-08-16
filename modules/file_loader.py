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
modules/file_loader.py
======================
Y2038 Inspector – Module 01: PCAP File Loader & Packet Viewer

Description:
    Provides both a GUI panel (Tkinter) and a CLI function for
    selecting, validating, and displaying metadata of a PCAP or
    PCAPNG capture file, followed by a one-line-per-packet summary
    table derived from Scapy's packet.summary() method.

    Validation logic:
      1. Extension check  – must be .pcap or .pcapng (case-insensitive)
      2. Magic-byte check – reads first 4 bytes; verifies known signatures
      3. Scapy streaming  – PcapReader used for memory-efficient iteration

    Packet viewer columns (one row per packet):
      #       Packet sequence number (1-based)
      Time    UTC timestamp  YYYY-MM-DD HH:MM:SS.ffffff
      Proto   Highest-layer protocol name (from Scapy summary)
      Src     Source address (IP or MAC if no IP layer)
      Dst     Destination address
      Len     Captured frame length in bytes
      Info    Scapy one-line summary string

    The packet rows are also stored in self._packet_rows (list of dicts)
    so that the File menu "Save As CSV" action can export them directly.

    Print support uses Python's tkinter.printdialog on Windows and the
    system lpr/lp command on POSIX systems (Linux/macOS).

Design decisions:
    • Scapy PcapReader (streaming) is used rather than rdpcap() so that
      large capture files do NOT require full RAM allocation.
    • Packet rows are populated lazily in a background thread via
      root.after() scheduling to keep the GUI responsive during loading.
    • CSV export uses the stdlib csv module; no pandas dependency.

Author:      Ewan Robinson
Module:      01 – File Loader / Packet Viewer
Version:     Imported from y2038_inspector.VERSION

References:
    [1]  Python tkinter.filedialog:
         https://docs.python.org/3/library/dialog.html#tkinter.filedialog.askopenfilename
    [2]  Python tkinter.ttk:
         https://docs.python.org/3/library/tkinter.ttk.html
    [3]  Scapy PcapReader (streaming PCAP read):
         https://scapy.readthedocs.io/en/latest/api/scapy.utils.html#scapy.utils.PcapReader
    [4]  Scapy packet.summary():
         https://scapy.readthedocs.io/en/latest/usage.html#quick-summary
    [5]  PCAP global header magic numbers:
         https://wiki.wireshark.org/Development/LibpcapFileFormat
    [6]  PCAPNG Section Header Block magic:
         https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng
    [7]  Python pathlib:
         https://docs.python.org/3/library/pathlib.html
    [8]  Python csv module:
         https://docs.python.org/3/library/csv.html
    [9]  Python threading module:
         https://docs.python.org/3/library/threading.html
    [10] tkinter.filedialog.asksaveasfilename:
         https://docs.python.org/3/library/dialog.html#tkinter.filedialog.asksaveasfilename
    [11] Python tempfile for print spooling:
         https://docs.python.org/3/library/tempfile.html
    [12] subprocess for POSIX lpr printing:
         https://docs.python.org/3/library/subprocess.html
"""

import csv
import datetime
import os
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from modules.theme import COLOURS, FONT_UI_SMALL, FONT_UI_BOLD

# Shared constants – imported from root launcher
try:
    from y2038_inspector import ASCII_ART, TOOL_NAME, VERSION
except ModuleNotFoundError:
    VERSION   = "0.12.8"
    TOOL_NAME = "Y2038 Inspector"
    ASCII_ART = "(ASCII art unavailable in standalone mode)"

# Module 03 – passive OT protocol recognition engine.
# Guarded so the loader still imports if the dissector module is absent.
try:
    from modules.protocol_dissector import ProtocolEngine
except Exception:                                  # noqa: BLE001
    ProtocolEngine = None

try:
    from modules.time_analysis.locate import (has_time_evidence as _has_time_evidence,
                                              epoch_offsets as _epoch_offsets)
except Exception:                                  # noqa: BLE001
    _has_time_evidence = None
    _epoch_offsets = None

try:
    from modules.logsetup import get_logger
    _log = get_logger(__name__)
except Exception:                                  # noqa: BLE001
    import logging
    _log = logging.getLogger("y2038.file_loader")

# Cache the Scapy layer classes once at import, rather than re-importing them
# inside _packet_to_row for every single packet (which adds up over a large
# capture). They may be None if Scapy isn't installed.
try:
    from scapy.layers.inet import IP as _IP        # type: ignore
except Exception:                                  # noqa: BLE001
    _IP = None
try:
    from scapy.layers.l2 import Ether as _Ether    # type: ignore
except Exception:                                  # noqa: BLE001
    _Ether = None


# ---------------------------------------------------------------------------
# CONSTANTS
# ---------------------------------------------------------------------------

SUPPORTED_EXTENSIONS = (".pcap", ".pcapng")

# Magic-byte signatures for PCAP format detection
# References: [5], [6]
PCAP_MAGIC_BYTES: set[bytes] = {
    b"\xd4\xc3\xb2\xa1",   # libpcap little-endian
    b"\xa1\xb2\xc3\xd4",   # libpcap big-endian
    b"\x4d\x3c\xb2\xa1",   # libpcap LE nanosecond timestamps
    b"\xa1\xb2\x3c\x4d",   # libpcap BE nanosecond timestamps
    b"\x0a\x0d\x0d\x0a",   # pcapng Section Header Block
}

# CSV column headers – must match keys produced by _packet_to_row()
CSV_COLUMNS = ["#", "Timestamp_UTC", "Protocol", "Src", "Dst", "Len", "Info"]


# ---------------------------------------------------------------------------
# SHARED VALIDATION HELPERS  (GUI + CLI)
# ---------------------------------------------------------------------------

def validate_pcap_file(file_path: str) -> tuple[bool, str]:
    """
    Validate that a file is a well-formed PCAP or PCAPNG capture.

    Checks performed (in order):
      1. Extension is .pcap or .pcapng (case-insensitive).
      2. File exists and is readable.
      3. First 4 bytes match a known libpcap or pcapng magic value.

    Parameters
    ----------
    file_path : str
        Path to the candidate file.

    Returns
    -------
    tuple[bool, str]
        (True,  "OK")                on success.
        (False, <reason string>)     on failure.

    References
    ----------
    [5] Wireshark LibpcapFileFormat wiki
    [6] IETF pcapng draft
    [7] pathlib
    """
    path = Path(file_path)

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return False, (
            f"Unsupported extension '{path.suffix}'. "
            f"Expected: {', '.join(SUPPORTED_EXTENSIONS)}"
        )

    if not path.is_file():
        return False, f"File not found: {file_path}"

    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        return False, f"Cannot read file: {exc}"

    if magic not in PCAP_MAGIC_BYTES:
        return False, (
            "File header does not match any known PCAP/PCAPNG signature. "
            f"(Got: {magic.hex().upper()})"
        )

    return True, "OK"


def get_pcap_metadata(file_path: str) -> dict:
    """
    Extract high-level metadata from a validated PCAP/PCAPNG file.

    Uses Scapy's PcapReader in streaming mode (memory-efficient).

    Parameters
    ----------
    file_path : str
        Path to a validated PCAP/PCAPNG file.

    Returns
    -------
    dict
        Keys: file_name, file_size_kb, packet_count,
              first_ts (float|None), last_ts (float|None),
              duration_s (float|None), error (str).

    References
    ----------
    [3] Scapy PcapReader
    """
    meta: dict = {
        "file_name":    Path(file_path).name,
        "file_size_kb": os.path.getsize(file_path) / 1024,
        "packet_count": 0,
        "first_ts":     None,
        "last_ts":      None,
        "duration_s":   None,
        "error":        "",
    }

    try:
        from scapy.utils import PcapReader          # type: ignore
        with PcapReader(file_path) as reader:
            for pkt in reader:
                meta["packet_count"] += 1
                ts = float(pkt.time)
                if meta["first_ts"] is None:
                    meta["first_ts"] = ts
                meta["last_ts"] = ts
        if meta["first_ts"] is not None:
            meta["duration_s"] = meta["last_ts"] - meta["first_ts"]
    except ImportError:
        meta["error"] = (
            "Scapy not installed. Run: pip install scapy"
        )
    except Exception as exc:                        # noqa: BLE001
        meta["error"] = f"Scapy read error: {exc}"

    return meta


def format_metadata(meta: dict) -> str:
    """
    Format a metadata dict as a human-readable string block.

    Parameters
    ----------
    meta : dict
        As returned by get_pcap_metadata().

    Returns
    -------
    str
    """
    sep = "─" * 58
    lines = [
        sep,
        f"  File       : {meta['file_name']}",
        f"  Size       : {meta['file_size_kb']:.2f} KiB "
        f"({meta['file_size_kb'] / 1024:.2f} MiB)",
    ]
    if meta["error"]:
        lines.append(f"  Warning    : {meta['error']}")
    else:
        lines.append(f"  Packets    : {meta['packet_count']:,}")
        if meta["first_ts"] is not None:
            fmt = "%Y-%m-%d %H:%M:%S UTC"
            t0  = datetime.datetime.utcfromtimestamp(meta["first_ts"]).strftime(fmt)
            t1  = datetime.datetime.utcfromtimestamp(meta["last_ts"]).strftime(fmt)
            lines += [
                f"  First pkt  : {t0}",
                f"  Last pkt   : {t1}",
                f"  Duration   : {meta['duration_s']:.3f} s",
            ]
    lines.append(sep)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# PACKET ROW BUILDER  (shared between GUI and CLI)
# ---------------------------------------------------------------------------

def _packet_to_row(pkt, seq: int) -> dict:
    """
    Convert a single Scapy packet to a flat dict suitable for one
    display row and one CSV row.

    Fields extracted:
        #             – 1-based sequence number
        Timestamp_UTC – ISO-format UTC timestamp with microseconds
        Protocol      – name of highest layer (Scapy .name attribute)
        Src           – source IP (or Ethernet src if no IP layer)
        Dst           – destination IP (or Ethernet dst if no IP layer)
        Len           – captured frame length in bytes
        Info          – Scapy packet.summary() one-liner

    Parameters
    ----------
    pkt : scapy.packet.Packet
        A single packet as yielded by PcapReader.
    seq : int
        1-based packet sequence number.

    Returns
    -------
    dict
        Keys match CSV_COLUMNS exactly.

    References
    ----------
    [3] Scapy PcapReader
    [4] Scapy packet.summary()
    """
    # ── Timestamp ──────────────────────────────────────────────────────
    ts_utc = datetime.datetime.utcfromtimestamp(float(pkt.time)).strftime(
        "%Y-%m-%d %H:%M:%S.%f"
    )

    # ── Protocol: walk layer stack to find highest named layer ─────────
    # Scapy builds a chain: Ether / IP / TCP / Raw, etc.
    # We take the last layer whose .name is not "Raw" or "Padding".
    proto = "Unknown"
    layer = pkt
    while layer:
        lname = getattr(layer, "name", "")
        if lname and lname not in ("Raw", "Padding", "NoPayload"):
            proto = lname
        # Move to next layer; hasattr guard for layers without payload
        layer = layer.payload if hasattr(layer, "payload") else None
        if layer and not hasattr(layer, "name"):
            break

    # ── Source / Destination ──────────────────────────────────────────
    # Prefer IP layer; fall back to Ethernet. Uses the module-level cached
    # layer classes (no per-packet import).
    src = dst = "—"
    try:
        if _IP is not None and pkt.haslayer(_IP):
            ip = pkt[_IP]
            src, dst = ip.src, ip.dst
        elif _Ether is not None and pkt.haslayer(_Ether):
            src, dst = pkt.src, pkt.dst
    except Exception:                  # noqa: BLE001
        src = dst = "—"

    # ── Frame length ───────────────────────────────────────────────────
    pkt_len = len(pkt)

    # ── Scapy one-line summary ─────────────────────────────────────────
    # packet.summary() returns a compact human-readable description.
    # Reference: [4]
    try:
        info = pkt.summary()
    except Exception:                      # noqa: BLE001
        info = "(summary unavailable)"

    return {
        "#":             seq,
        "Timestamp_UTC": ts_utc,
        "Protocol":      proto,
        "Src":           src,
        "Dst":           dst,
        "Len":           pkt_len,
        "Info":          info,
    }


# ---------------------------------------------------------------------------
# CLI INTERFACE
# ---------------------------------------------------------------------------

def load_pcap_cli(file_path: str) -> Optional[list]:
    """
    CLI entry point: validate file, print metadata, then print
    one summary line per packet to stdout.

    Parameters
    ----------
    file_path : str
        Path supplied via --file CLI argument.

    Returns
    -------
    list[dict] | None
        List of packet-row dicts on success; None on validation failure.

    References
    ----------
    [3] Scapy PcapReader
    [4] Scapy packet.summary()
    """
    print(f"\n[Module 01 – File Loader / Packet Viewer]\n")
    print(f"  Selected : {file_path}\n")

    valid, reason = validate_pcap_file(file_path)
    if not valid:
        print(f"  [FAIL] {reason}\n")
        return None

    print("  [OK]  File format validated.")
    meta = get_pcap_metadata(file_path)
    print(format_metadata(meta))

    # ── One-line-per-packet output ──────────────────────────────────────
    # Column widths chosen to fit an 80-char terminal when possible.
    hdr = (
        f"{'#':>5}  {'Timestamp UTC':22}  {'Proto':<12}  "
        f"{'Src':<17}  {'Dst':<17}  {'Len':>5}  Info"
    )
    print(hdr)
    print("─" * len(hdr))

    try:
        from scapy.utils import PcapReader          # type: ignore
        rows = []
        with PcapReader(file_path) as reader:
            for seq, pkt in enumerate(reader, start=1):
                row = _packet_to_row(pkt, seq)
                rows.append(row)
                line = (
                    f"{row['#']:>5}  {row['Timestamp_UTC']:22}  "
                    f"{row['Protocol']:<12}  {row['Src']:<17}  "
                    f"{row['Dst']:<17}  {row['Len']:>5}  {row['Info']}"
                )
                print(line)
        print(f"\n  Total packets displayed: {len(rows):,}\n")
        return rows

    except ImportError:
        print("\n  [ERROR] Scapy not installed. pip install scapy\n")
        return None
    except Exception as exc:                        # noqa: BLE001
        print(f"\n  [ERROR] {exc}\n")
        return None


# ---------------------------------------------------------------------------
# CSV EXPORT HELPER  (used by both GUI menu and future CLI --export flag)
# ---------------------------------------------------------------------------

def export_rows_to_csv(rows: list, dest_path: str) -> tuple[bool, str]:
    """
    Write a list of packet-row dicts to a CSV file.

    Parameters
    ----------
    rows : list[dict]
        Each dict as produced by _packet_to_row().
    dest_path : str
        Destination file path including .csv extension.

    Returns
    -------
    tuple[bool, str]
        (True, "OK") on success; (False, error_message) on failure.

    References
    ----------
    [8] Python csv module:
        https://docs.python.org/3/library/csv.html
    """
    try:
        with open(dest_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        return True, "OK"
    except OSError as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# PRINT HELPER  (cross-platform)
# ---------------------------------------------------------------------------

def print_packet_listing(rows: list, file_name: str) -> tuple[bool, str]:
    """
    Send the current packet listing to the system printer.

    Strategy:
      • Windows : write a temporary plain-text file, open it with
                  the default association via os.startfile('…', 'print').
      • POSIX   : write to a temp file, invoke lpr (CUPS) via subprocess.
                  Falls back to lp if lpr is not found.

    Parameters
    ----------
    rows : list[dict]
        Packet rows as produced by _packet_to_row().
    file_name : str
        Basename of the capture file (used in print header only).

    Returns
    -------
    tuple[bool, str]
        (True, "OK") or (False, error_message).

    References
    ----------
    [11] Python tempfile: https://docs.python.org/3/library/tempfile.html
    [12] Python subprocess: https://docs.python.org/3/library/subprocess.html
    """
    # Build plain-text content
    now  = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    hdr  = (
        f"Y2038 Inspector v{VERSION} – Packet Listing\n"
        f"File   : {file_name}\n"
        f"Printed: {now}\n"
        f"{'─' * 80}\n"
        f"{'#':>5}  {'Timestamp UTC':22}  {'Proto':<12}  "
        f"{'Src':<17}  {'Dst':<17}  {'Len':>5}  Info\n"
        f"{'─' * 80}\n"
    )
    body_lines = [
        (
            f"{r['#']:>5}  {r['Timestamp_UTC']:22}  "
            f"{r['Protocol']:<12}  {r['Src']:<17}  "
            f"{r['Dst']:<17}  {r['Len']:>5}  {r['Info']}"
        )
        for r in rows
    ]
    content = hdr + "\n".join(body_lines) + "\n"

    try:
        # Write to a named temp file (deleted after use)
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            delete=False,
            encoding="utf-8",
        ) as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        if sys.platform == "win32":
            # os.startfile with 'print' verb sends to default printer.
            # Reference: https://docs.python.org/3/library/os.html#os.startfile
            os.startfile(tmp_path, "print")
        else:
            # POSIX: prefer lpr (CUPS), fall back to lp
            printer_cmd = "lpr" if _cmd_exists("lpr") else "lp"
            result = subprocess.run(
                [printer_cmd, tmp_path],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                return False, f"{printer_cmd} error: {result.stderr.strip()}"

        return True, "OK"

    except Exception as exc:                        # noqa: BLE001
        return False, str(exc)
    finally:
        # Clean up temp file (Windows spools asynchronously; delay is safe)
        try:
            if sys.platform != "win32":
                os.unlink(tmp_path)
        except Exception:                           # noqa: BLE001
            pass


def _cmd_exists(name: str) -> bool:
    """Return True if a command-line program is available on PATH."""
    from shutil import which
    return which(name) is not None


# ---------------------------------------------------------------------------
# PACKET DETAIL  –  on-demand fetch + child detail window
# ---------------------------------------------------------------------------

# Local palette (mirrors the gui_main dark-terminal theme).
_DETAIL_COLOURS = {
    "bg":     COLOURS["bg_dark"],
    "mid":    COLOURS["bg_mid"],
    "fg":     COLOURS["fg_primary"],
    "accent": COLOURS["fg_accent"],
    "dim":    COLOURS["fg_dim"],
}


def get_packet_at(file_path: str, index: int):
    """
    Return the Scapy packet at the given 1-based index, or None.

    Re-reads the capture with PcapReader (streaming) and stops at the
    requested packet, so memory use stays bounded even for large files –
    consistent with the loader's streaming design. Re-reading on demand
    avoids holding every packet object in RAM just to support detail view.

    Parameters
    ----------
    file_path : str
        Path to the (already validated) capture file.
    index : int
        1-based packet sequence number (matches the viewer's "#" column).

    Returns
    -------
    scapy.packet.Packet | None

    References
    ----------
    [3] Scapy PcapReader (streaming)
    """
    try:
        from scapy.utils import PcapReader          # type: ignore
        with PcapReader(file_path) as reader:
            for seq, pkt in enumerate(reader, start=1):
                if seq == index:
                    return pkt
    except Exception:                              # noqa: BLE001
        return None
    return None


def _pkt_payload(pkt) -> bytes:
    """Application bytes above TCP/UDP for a scapy packet, or b''."""
    try:
        from scapy.layers.inet import TCP, UDP     # type: ignore
        for L in (TCP, UDP):
            if pkt.haslayer(L):
                return bytes(pkt[L].payload)
    except Exception:                              # noqa: BLE001
        pass
    try:
        from scapy.packet import Raw               # type: ignore
        if pkt.haslayer(Raw):
            return bytes(pkt[Raw].load)
    except Exception:                              # noqa: BLE001
        pass
    return b""


def _front(win, parent) -> None:
    """
    Keep a child window in front of its parent so it can't be lost behind the
    main window. transient() ties it to the parent (the window manager then
    won't send it below the parent), and a brief topmost pin plus lift/focus
    bring it to the front the moment it opens. Not a hard modal grab, so you
    can still open more than one detail window at a time.
    """
    try:
        win.transient(parent)
    except Exception:                              # noqa: BLE001
        pass
    try:
        win.lift()
        win.focus_set()
        win.attributes("-topmost", True)
        win.after(400, lambda: win.attributes("-topmost", False))
    except Exception:                              # noqa: BLE001
        pass


class PacketDetailWindow(tk.Toplevel):
    """
    Wireshark-style detail for one packet: the layer/field tree, the raw hex,
    and - the point of this tool - the time-relevant bytes shaded and
    annotated with why they do (or don't) matter for the 2038/2036 rollover.
    """

    def __init__(self, parent, pkt, seq: int, file_name: str = "",
                 protocol: str = "", field_locations=None) -> None:
        super().__init__(parent)
        self.pkt = pkt
        self.protocol = protocol or ""
        self.field_locations = field_locations or []
        self.title(f"Packet #{seq}  –  {file_name}")
        self.configure(bg=_DETAIL_COLOURS["bg"])
        self.geometry("880x720")
        self.minsize(560, 460)
        self._build(seq)
        _front(self, parent)

    # ------------------------------------------------------------------

    def _build(self, seq: int) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=2)   # field tree
        self.rowconfigure(2, weight=4)   # time-field proof (needs the room)
        self.rowconfigure(3, weight=1)   # full hex dump (kept compact)

        # ── Summary line ────────────────────────────────────────────
        try:
            summary = self.pkt.summary()
        except Exception:                          # noqa: BLE001
            summary = "(summary unavailable)"
        tk.Label(
            self, text=f"Packet #{seq}    {summary}",
            bg=_DETAIL_COLOURS["mid"], fg=_DETAIL_COLOURS["accent"],
            font=FONT_UI_BOLD, anchor="w", padx=8, pady=6,
        ).grid(row=0, column=0, sticky="ew")

        # ── Decoded header fields (Treeview) ────────────────────────
        ff = ttk.LabelFrame(self, text="  Decoded header fields  ")
        ff.grid(row=1, column=0, sticky="nsew", padx=8, pady=(6, 4))
        ff.rowconfigure(0, weight=1)
        ff.columnconfigure(0, weight=1)

        tree = ttk.Treeview(ff, columns=("value",), show="tree headings")
        tree.heading("#0",    text="Layer / Field")
        tree.heading("value", text="Value")
        tree.column("#0",    width=300, anchor="w", minwidth=120)
        tree.column("value", width=500, anchor="w", minwidth=120)
        vsb = ttk.Scrollbar(ff, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        self._populate_fields(tree)

        # ── Time-field proof: the bytes Module 05 leaned on ─────────
        # This is the whole reason for double-clicking a packet here: the
        # application payload with the time-relevant bytes shaded, plus a
        # plain-language note on each one.
        self._build_proof_section(row=2)

        # ── Raw bytes (hex dump) ────────────────────────────────────
        hf = ttk.LabelFrame(self, text="  Raw bytes (hex dump: headers + payload)  ")
        hf.grid(row=3, column=0, sticky="nsew", padx=8, pady=(4, 4))
        hf.rowconfigure(0, weight=1)
        hf.columnconfigure(0, weight=1)

        txt = tk.Text(
            hf, bg=_DETAIL_COLOURS["bg"], fg=_DETAIL_COLOURS["fg"],
            font=("Courier New", 9), wrap="none", bd=0, relief="flat",
            height=6,                       # compact - it's the least useful pane
        )
        hsb = ttk.Scrollbar(hf, orient="vertical",   command=txt.yview)
        hxb = ttk.Scrollbar(hf, orient="horizontal", command=txt.xview)
        txt.configure(yscrollcommand=hsb.set, xscrollcommand=hxb.set)
        txt.grid(row=0, column=0, sticky="nsew")
        hsb.grid(row=0, column=1, sticky="ns")
        hxb.grid(row=1, column=0, sticky="ew")
        txt.insert("1.0", self._hexdump())
        txt.configure(state="disabled")

        # ── Close button ────────────────────────────────────────────
        btns = tk.Frame(self, bg=_DETAIL_COLOURS["bg"])
        btns.grid(row=4, column=0, sticky="e", padx=8, pady=(2, 8))
        ttk.Button(btns, text="Close", command=self.destroy, width=10).grid(
            row=0, column=0
        )
        self.bind("<Escape>", lambda _e: self.destroy())

    # ------------------------------------------------------------------

    def _populate_fields(self, tree: ttk.Treeview) -> None:
        """
        Walk the layer stack and insert one node per layer, with a child
        row per field (every field in fields_desc, not just set ones).
        The final Raw layer carries the payload bytes in its 'load' field.
        """
        try:
            from scapy.packet import NoPayload     # type: ignore
        except Exception:                          # noqa: BLE001
            NoPayload = None

        layer = self.pkt
        guard = 0
        while layer is not None and guard < 64:
            guard += 1
            lname = getattr(layer, "name", layer.__class__.__name__)
            node = tree.insert("", "end", text=lname, open=True, values=("",))

            for f in (getattr(layer, "fields_desc", []) or []):
                fname = getattr(f, "name", str(f))
                try:
                    val = layer.getfieldval(fname)
                    rep = layer.get_field(fname).i2repr(layer, val)
                except Exception:                  # noqa: BLE001
                    try:
                        rep = repr(getattr(layer, fname))
                    except Exception:              # noqa: BLE001
                        rep = "?"
                tree.insert(node, "end", text=fname, values=(rep,))

            nxt = getattr(layer, "payload", None)
            if nxt is None or (NoPayload is not None and isinstance(nxt, NoPayload)):
                break
            if not getattr(nxt, "fields_desc", None) and \
               getattr(nxt, "name", None) is None:
                break
            layer = nxt

    # ------------------------------------------------------------------

    # Bright, saturated shades so the flagged bytes stand out on the dark hex.
    _PALETTE = ["#e5484d", "#ff8c2b", "#3b9eff", "#46c25a", "#c26bff", "#f5c518"]

    _PORT_PROTO = {
        123: "NTP", 502: "Modbus/TCP", 20000: "DNP3/TCP",
        47808: "BACnet/IP", 34964: "PROFINET/IP",
    }

    def _ports(self):
        """(sport, dport) from the packet, or (None, None)."""
        try:
            from scapy.layers.inet import TCP, UDP     # type: ignore
            for L in (TCP, UDP):
                if self.pkt.haslayer(L):
                    seg = self.pkt[L]
                    return int(seg.sport), int(seg.dport)
        except Exception:                              # noqa: BLE001
            pass
        return None, None

    def _effective_protocol(self) -> str:
        """
        The attributed protocol, or - if the packet wasn't attributed (e.g. a
        suspected/unrecognised flow) - a guess from the well-known port, so the
        right byte locator still runs. NTP in particular MUST use its own
        locator: its 1900-epoch timestamps aren't Unix epochs, so the generic
        scanner would find nothing.
        """
        if self.protocol:
            return self.protocol
        sp, dp = self._ports()
        for p in (sp, dp):
            if p in self._PORT_PROTO:
                return self._PORT_PROTO[p]
        # TCP/102 is ambiguous (S7 vs MMS); try MMS first (its UtcTime is the
        # 2038-relevant one), then S7.
        if 102 in (sp, dp):
            return "MMS/IEC61850"
        return ""

    def _app_payload(self) -> bytes:
        """The application bytes above TCP/UDP - what Module 05 actually saw."""
        try:
            from scapy.layers.inet import TCP, UDP     # type: ignore
            for L in (TCP, UDP):
                if self.pkt.haslayer(L):
                    return bytes(self.pkt[L].payload)
        except Exception:                              # noqa: BLE001
            pass
        try:
            from scapy.packet import Raw               # type: ignore
            if self.pkt.haslayer(Raw):
                return bytes(self.pkt[Raw].load)
        except Exception:                              # noqa: BLE001
            pass
        return b""

    def _confirmed_annots(self, payload: bytes) -> list:
        """
        Annotations for deep-scan-confirmed embedded epochs that THIS packet
        actually carries (value at the confirmed offset is a plausible epoch).
        This is what makes an "Embedded (deep scan)" / TCP-IP verdict examinable
        down at the packet level.
        """
        out = []
        try:
            from modules.time_analysis.base import (decode_unix,
                                                    plausible_unix_seconds)
        except Exception:                              # noqa: BLE001
            return out
        for loc in self.field_locations or []:
            off = int(loc.get("offset", -1))
            endian = loc.get("endian", "big")
            unit = loc.get("unit", "seconds")
            nbytes = int(loc.get("width", 32)) // 8
            if off < 0 or off + nbytes > len(payload):
                continue
            v = int.from_bytes(payload[off:off + nbytes], endian)
            if nbytes == 4 and not plausible_unix_seconds(v):
                continue                                # this packet doesn't carry it
            out.append({
                "offset": off, "length": nbytes,
                "label": f"CONFIRMED embedded epoch @ offset {off} ({endian}, deep scan)",
                "comment": (f"The cross-packet deep scan confirmed a {nbytes * 8}-bit "
                            f"{unit} field here = {decode_unix(v, unit)}. This is the "
                            "evidence behind the Module 05 verdict for this flow - "
                            "a bare 32-bit epoch exposed to the 2038 rollover."),
            })
        return out

    def _build_proof_section(self, row: int) -> None:
        """
        Application payload with the time-relevant bytes shaded, and a note
        per shaded range explaining what it is and why it matters (or doesn't)
        for the 2038/2036 rollover. Uses the Module 05 byte locator.
        """
        try:
            from modules.time_analysis.locate import locate_time_fields
            payload = self._app_payload()
            proto = self._effective_protocol()
            if payload:
                confirmed = self._confirmed_annots(payload)
                # If the deep scan confirmed an embedded epoch that this packet
                # actually carries, show exactly that. Otherwise fall back to
                # the structured locator, plus a generic embedded scan so an
                # embedded timestamp can still be examined here.
                annots = confirmed or locate_time_fields(
                    proto, payload, include_generic=True)
            else:
                annots = []
        except Exception:                              # noqa: BLE001
            _log.exception("packet detail: time-field locate failed")
            payload, proto, annots = b"", self.protocol, []

        shown = self.protocol or (proto and f"{proto} (by port)") or "unknown"
        n = len(annots)
        title = (f"  Time-field proof  —  {shown}  —  "
                 + (f"{n} field(s) highlighted  " if n else "nothing located  "))
        pf = ttk.LabelFrame(self, text=title)
        pf.grid(row=row, column=0, sticky="nsew", padx=8, pady=(4, 4))
        pf.columnconfigure(0, weight=1)
        pf.rowconfigure(0, weight=1)

        if not payload:
            tk.Label(
                pf, text="No application payload in this packet to analyse.",
                bg=_DETAIL_COLOURS["bg"], fg=_DETAIL_COLOURS["dim"],
                font=("Courier New", 9), anchor="w", padx=8, pady=6,
            ).grid(row=0, column=0, sticky="ew")
            return

        # Row 0 (hex) expands; row 1 (notes) is a fixed, scrollable strip so a
        # long description can never squash the hex dump above it.
        pf.rowconfigure(0, weight=1)
        pf.rowconfigure(1, weight=0)

        # Shaded payload hex - given the room now.
        hexf = tk.Frame(pf, bg=_DETAIL_COLOURS["bg"])
        hexf.grid(row=0, column=0, sticky="nsew")
        hexf.rowconfigure(0, weight=1)
        hexf.columnconfigure(0, weight=1)
        htxt = tk.Text(
            hexf, bg=_DETAIL_COLOURS["bg"], fg=_DETAIL_COLOURS["fg"],
            font=("Courier New", 9), wrap="none", bd=0, height=10,
        )
        hsb = ttk.Scrollbar(hexf, orient="vertical", command=htxt.yview)
        htxt.configure(yscrollcommand=hsb.set)
        htxt.grid(row=0, column=0, sticky="nsew")
        hsb.grid(row=0, column=1, sticky="ns")
        self._shade_payload(htxt, payload, annots)
        htxt.configure(state="disabled")

        # Per-range notes, colour-matched to the shading. Compact + scrollable.
        notef = tk.Frame(pf, bg=_DETAIL_COLOURS["bg"])
        notef.grid(row=1, column=0, sticky="ew", padx=4, pady=(4, 4))
        notef.columnconfigure(0, weight=1)
        note = tk.Text(
            notef, bg=_DETAIL_COLOURS["bg"], fg=_DETAIL_COLOURS["fg"],
            font=("Courier New", 9), wrap="word", bd=0, height=6,
        )
        nsb = ttk.Scrollbar(notef, orient="vertical", command=note.yview)
        note.configure(yscrollcommand=nsb.set)
        note.grid(row=0, column=0, sticky="ew")
        nsb.grid(row=0, column=1, sticky="ns")
        if not annots:
            note.insert(
                "end",
                "No time field is located in THIS packet. The protocol's verdict "
                "comes from other packets in the flow (or the cross-packet deep "
                "scan). Try a packet that actually carries the timestamp - e.g. a "
                "read RESPONSE for Modbus, or a server reply for NTP.",
            )
        else:
            note.insert("end", "Shaded bytes above are the time field(s) the "
                               "analysis relied on:\n\n")
            for i, a in enumerate(annots):
                tag = f"note{i}"
                note.tag_configure(
                    tag, foreground=COLOURS["bg_dark"],
                    background=self._PALETTE[i % len(self._PALETTE)])
                note.insert(
                    "end",
                    f"  [{a['offset']}..{a['offset'] + a['length'] - 1}] ", tag)
                note.insert("end", f" {a['label']}\n        {a['comment']}\n\n")
        note.configure(state="disabled")

    def _shade_payload(self, txt, payload: bytes, annots) -> None:
        """Render a payload hex dump and shade each annotated byte range."""
        for i, colour in enumerate(self._PALETTE):
            # Dark text on the bright shade reads well across the whole palette.
            txt.tag_configure(f"hl{i}", background=colour, foreground=COLOURS["bg_dark"])

        hex_pos = {}      # byte index -> (line, col_start, col_end) of hex pair
        asc_pos = {}      # byte index -> (line, col) of ascii char
        lines = []
        for base in range(0, len(payload), 16):
            chunk = payload[base:base + 16]
            s = f"{base:04x}  "
            for j, b in enumerate(chunk):
                start = len(s)
                s += f"{b:02x}"
                hex_pos[base + j] = (len(lines), start, len(s))
                s += " "
            s = s.ljust(6 + 16 * 3) + " "
            ascii_start = len(s)
            for j, b in enumerate(chunk):
                asc_pos[base + j] = (len(lines), ascii_start + j)
            s += "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(s)
        txt.insert("1.0", "\n".join(lines))

        for idx, a in enumerate(annots):
            tag = f"hl{idx % len(self._PALETTE)}"
            for k in range(a["offset"], a["offset"] + a["length"]):
                if k in hex_pos:
                    ln, cs, ce = hex_pos[k]
                    txt.tag_add(tag, f"{ln + 1}.{cs}", f"{ln + 1}.{ce}")
                if k in asc_pos:
                    ln, c = asc_pos[k]
                    txt.tag_add(tag, f"{ln + 1}.{c}", f"{ln + 1}.{c + 1}")

    def _hexdump(self) -> str:
        """Return a hex dump of the whole frame, with graceful fallbacks."""
        try:
            from scapy.utils import hexdump         # type: ignore
            return hexdump(self.pkt, dump=True)
        except Exception as exc:                    # noqa: BLE001
            try:
                return bytes(self.pkt).hex(" ")
            except Exception:                      # noqa: BLE001
                return f"(hex dump unavailable: {exc})"


# ---------------------------------------------------------------------------
# GUI PANEL  –  FileLoaderFrame
# ---------------------------------------------------------------------------

class FileLoaderFrame(ttk.LabelFrame):
    """
    Tkinter LabelFrame: PCAP file selector + one-line-per-packet viewer.

    Layout
    ------
    ┌─ Module 01 – PCAP File Loader / Packet Viewer ───────────────────┐
    │  [Browse…]   <selected filename>                                  │
    │  ──────────────────────────────────────────────────────────────   │
    │  Metadata summary (size, packets, duration)                       │
    │  ──────────────────────────────────────────────────────────────   │
    │  Packet table  (#  Timestamp  Proto  Src  Dst  Len  Info)        │
    │  (vertical + horizontal scrollbars)                               │
    └───────────────────────────────────────────────────────────────────┘

    Public attributes
    -----------------
    selected_path : tk.StringVar
        Set to the basename of the currently loaded file, or "" when
        no file is loaded.  Downstream modules can trace() this.

    packet_rows : list[dict]
        List of row dicts (keys = CSV_COLUMNS).  Populated after a
        successful file load.  Used by the File menu for Save/Print.

    current_file_path : str | None
        Absolute path of the currently loaded file (None if none).

    References
    ----------
    [1]  tkinter.filedialog
    [2]  tkinter.ttk
    [3]  Scapy PcapReader
    [9]  Python threading
    """

    # Treeview column definitions: (column_id, heading, width, anchor)
    # (col_id, heading, widest-expected-value, anchor, stretch). The pixel
    # width is measured from the actual cell font at build time (see _build),
    # so columns fit their data on HiDPI/scaled displays instead of clipping,
    # and Info stretches to take up the slack rather than leaving a horizontal
    # scrollbar.
    _COLUMNS = [
        ("#",     "#",             "9999999",             "e", False),
        ("ts",    "Timestamp UTC", "2026-08-14 23:59:59.000000", "w", False),
        ("proto", "Protocol",      "MMS/IEC61850  ",      "w", False),
        ("src",   "Src",           "aa:bb:cc:dd:ee:ff  ", "w", False),
        ("dst",   "Dst",           "aa:bb:cc:dd:ee:ff  ", "w", False),
        ("len",   "Len",           "99999",               "e", False),
        ("info",  "Info",          "TCP 12345 > 502 [SYN] rollover evidence here", "w", True),
    ]

    def __init__(self, parent: tk.Widget, **kwargs) -> None:
        # Title lives in the collapsible section bar (see gui_main).
        super().__init__(parent, **kwargs)

        # Public state
        self.selected_path:    tk.StringVar = tk.StringVar(value="")
        self.packet_rows:      list         = []
        self.current_file_path: Optional[str] = None

        # Callback invoked with the passive protocol-recognition summary
        # (a list of dicts) when a load completes, or with None on close.
        # gui_main.py wires this to the OT Protocol Recognition panel.
        self.protocol_callback = None

        # Module 05 time-field analysis results, pushed to the time panel.
        self.time_analysis_callback = None
        # Toggles the time panel's "analysing…" spinner (True/False).
        self.time_analysing_callback = None
        # Inputs captured during load, consumed by the analysis thread once
        # the load has finished. (sample_percent, names, proto_samples, raw).
        self._pending_time_inputs = None

        # Returns the user-chosen time-analysis sample percentage (set by
        # gui_main to the time panel's getter). Read on the main thread at
        # load time and passed into the engine.
        self.sample_percent_getter = None

        # IP-conversation tally captured from the protocol engine after a
        # load. Consumed by modules.network_map to build the topology view.
        self._conversation_tally: list = []

        # Per-host facts captured from the engine, for the asset inventory.
        self._host_inventory: dict = {}

        # Internal state
        self._load_thread: Optional[threading.Thread] = None

        self._build_widgets()

    # ------------------------------------------------------------------
    # Widget construction
    # ------------------------------------------------------------------

    def _build_widgets(self) -> None:
        """Create and grid all child widgets."""
        self.columnconfigure(0, weight=1)

        # ── Row 0: Browse + filename ────────────────────────────────
        top = ttk.Frame(self)
        top.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 4))
        top.columnconfigure(1, weight=1)

        ttk.Button(
            top, text="Browse…", command=self._on_browse, width=12
        ).grid(row=0, column=0, padx=(0, 8), sticky="w")

        self.selected_path.set("No file selected – click Browse… or use File › Open")
        ttk.Label(
            top,
            textvariable=self.selected_path,
            foreground=COLOURS["fg_accent"],
            font=FONT_UI_BOLD,
            anchor="w",
        ).grid(row=0, column=1, sticky="ew")

        # ── Row 1: Separator ────────────────────────────────────────
        ttk.Separator(self, orient="horizontal").grid(
            row=1, column=0, sticky="ew", padx=10, pady=(0, 4)
        )

        # ── Row 2: Metadata text ────────────────────────────────────
        self._meta_text = tk.Text(
            self,
            height=5,
            state="disabled",
            font=("Courier New", 9),
            bg=COLOURS["bg_dark"],
            fg=COLOURS["fg_primary"],
            relief="flat",
            wrap="none",
            bd=0,
        )
        self._meta_text.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 4))

        # ── Row 3: Separator ────────────────────────────────────────
        ttk.Separator(self, orient="horizontal").grid(
            row=3, column=0, sticky="ew", padx=10, pady=(0, 4)
        )

        # ── Row 4: Protocol filter bar ──────────────────────────────
        # Lets you narrow the listing to a single protocol. We filter on
        # the Protocol column (the highest named Scapy layer), which is
        # exactly what the row shows, so "what you pick is what you see".
        filt = ttk.Frame(self)
        filt.grid(row=4, column=0, sticky="ew", padx=10, pady=(0, 4))
        ttk.Label(filt, text="Show protocol:").grid(row=0, column=0, padx=(0, 6))
        self._proto_filter = tk.StringVar(value="All")
        self._proto_combo = ttk.Combobox(
            filt,
            textvariable=self._proto_filter,
            state="readonly",
            width=22,
            values=("All",),
        )
        self._proto_combo.grid(row=0, column=1, sticky="w")
        # <<ComboboxSelected>> fires when the user picks an item. Ref:
        # https://docs.python.org/3/library/tkinter.ttk.html#tkinter.ttk.Combobox
        self._proto_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_filter())

        self._filter_count_var = tk.StringVar(value="")
        ttk.Label(
            filt,
            textvariable=self._filter_count_var,
            foreground="#8b949e",
            font=FONT_UI_SMALL,
        ).grid(row=0, column=2, sticky="w", padx=(10, 0))

        # Per-protocol colour legend (populated once protocols are known). The
        # rows in the list are shaded by protocol so a given protocol can be
        # picked out at a glance - handy when only some packets carry evidence.
        self._legend = ttk.Frame(filt)
        self._legend.grid(row=1, column=0, columnspan=4, sticky="w", pady=(4, 0))
        self._proto_colours: dict = {}

        # ── Row 5: Packet Treeview + scrollbars ─────────────────────
        tv_frame = ttk.Frame(self)
        tv_frame.grid(row=5, column=0, sticky="nsew", padx=10, pady=(0, 10))
        tv_frame.rowconfigure(0, weight=1)
        tv_frame.columnconfigure(0, weight=1)
        self.rowconfigure(5, weight=1)

        col_ids = [c[0] for c in self._COLUMNS]
        self._tree = ttk.Treeview(
            tv_frame,
            columns=col_ids,
            show="headings",
            height=18,
            selectmode="browse",
        )

        # Size each column to the wider of its heading and its widest expected
        # value, measured in the real cell font so it scales with the display.
        import tkinter.font as tkfont
        cell_font = tkfont.Font(family="Courier New", size=9)
        for col_id, heading, sample, anchor, stretch in self._COLUMNS:
            w = max(cell_font.measure(heading), cell_font.measure(sample)) + 24
            self._tree.heading(col_id, text=heading)
            self._tree.column(col_id, width=w, minwidth=w,
                              anchor=anchor, stretch=stretch)

        v_sb = ttk.Scrollbar(tv_frame, orient="vertical",   command=self._tree.yview)
        h_sb = ttk.Scrollbar(tv_frame, orient="horizontal", command=self._tree.xview)
        self._tree.configure(yscrollcommand=v_sb.set, xscrollcommand=h_sb.set)

        self._tree.grid(row=0, column=0, sticky="nsew")
        v_sb.grid(row=0, column=1, sticky="ns")
        h_sb.grid(row=1, column=0, sticky="ew")

        # Double-click a packet row to open its full detail window.
        self._tree.bind("<Double-1>", self._on_row_double_click)
        # Selecting a row emphasises every row of the same protocol, so you can
        # trace one protocol's packets through the list quickly.
        self._tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        # ── Row 6: Progress / status label ──────────────────────────
        self._progress_var = tk.StringVar(value="")
        ttk.Label(
            self,
            textvariable=self._progress_var,
            foreground=COLOURS["fg_amber"],
            font=FONT_UI_SMALL,
            anchor="w",
        ).grid(row=6, column=0, sticky="ew", padx=12, pady=(0, 6))

    # ------------------------------------------------------------------
    # Public API  (called by File menu actions in gui_main.py)
    # ------------------------------------------------------------------

    def load_file(self, file_path: str) -> None:
        """
        Public entry point: validate and load a PCAP file.

        Called by _on_browse() internally, and by the File › Open
        menu action in gui_main.py.

        Parameters
        ----------
        file_path : str
            Absolute path to a PCAP/PCAPNG file.
        """
        valid, reason = validate_pcap_file(file_path)
        if not valid:
            messagebox.showerror("Invalid File", f"Cannot open file:\n\n{reason}",
            parent=self.winfo_toplevel())
            return

        self.current_file_path = file_path
        self.selected_path.set(Path(file_path).name)
        self.packet_rows = []
        self._clear_tree()
        self._set_busy(True)        # processing indicator until load completes
        self._write_meta_text("  Reading metadata…\n")
        self._progress_var.set("Loading packets…")

        # ── Metadata (fast – runs synchronously) ─────────────────────
        meta = get_pcap_metadata(file_path)
        self._write_meta_text(
            f"\n  Full path  : {file_path}\n" + format_metadata(meta) + "\n"
        )

        # ── Packet loading (potentially slow – background thread) ─────
        # Uses threading so the Tkinter main loop stays responsive.
        # Results are queued back to the main thread via root.after().
        # Reference: [9] threading module
        # Read the chosen time-analysis sample percentage now, on the main
        # thread (Tk variables shouldn't be read from the worker thread).
        sample_percent = 5.0
        if self.sample_percent_getter is not None:
            try:
                sample_percent = float(self.sample_percent_getter())
            except Exception:                       # noqa: BLE001
                sample_percent = 5.0

        self._load_thread = threading.Thread(
            target=self._load_packets_thread,
            args=(file_path, sample_percent),
            daemon=True,
        )
        self._load_thread.start()

    def close_file(self) -> None:
        """
        Clear all loaded data from the viewer.

        Called by File › Close menu action.
        """
        self.current_file_path = None
        self.packet_rows       = []
        self._conversation_tally = []
        self._host_inventory   = {}
        self._pending_time_inputs = None
        if self.time_analysing_callback is not None:
            self.time_analysing_callback(False)
        self._clear_tree()
        self._write_meta_text("")
        self.selected_path.set("No file selected – click Browse… or use File › Open")
        self._progress_var.set("")

        # Reset the protocol filter back to "All".
        self._proto_filter.set("All")
        self._proto_combo.configure(values=("All",))
        self._filter_count_var.set("")

        # Reset the OT Protocol Recognition panel.
        self._publish_protocols(None)
        # Reset the Time-Field Analysis panel.
        self._publish_time_analysis([])

    def save_as_csv(self) -> None:
        """
        Prompt the user for a save path and write packet rows to CSV.

        Called by File › Save As › CSV menu action.

        References
        ----------
        [8]  Python csv module
        [10] tkinter.filedialog.asksaveasfilename
        """
        if not self.packet_rows:
            messagebox.showwarning(
                "No Data", "No packets loaded. Open a PCAP file first.",
            parent=self.winfo_toplevel())
            return

        default_name = ""
        if self.current_file_path:
            default_name = Path(self.current_file_path).stem + "_packets.csv"

        dest = filedialog.asksaveasfilename(
            title="Save packet listing as CSV",
            initialfile=default_name,
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            parent=self.winfo_toplevel())
        if not dest:
            return   # user cancelled

        self._set_busy(True)
        try:
            ok, msg = export_rows_to_csv(self.packet_rows, dest)
        finally:
            self._set_busy(False)
        if ok:
            messagebox.showinfo(
                "Saved",
                f"Packet listing saved to:\n{dest}\n\n"
                f"Rows written: {len(self.packet_rows):,}",
            parent=self.winfo_toplevel())
        else:
            messagebox.showerror("Save Failed", f"Could not write CSV:\n{msg}",
            parent=self.winfo_toplevel())

    def print_listing(self) -> None:
        """
        Send the current packet listing to the system printer.

        Called by File › Print menu action.

        References
        ----------
        [11] tempfile
        [12] subprocess
        """
        if not self.packet_rows:
            messagebox.showwarning(
                "No Data", "No packets loaded. Open a PCAP file first.",
            parent=self.winfo_toplevel())
            return

        fname = Path(self.current_file_path).name if self.current_file_path else "unknown"
        self._set_busy(True)
        try:
            ok, msg = print_packet_listing(self.packet_rows, fname)
        finally:
            self._set_busy(False)
        if ok:
            messagebox.showinfo(
                "Print", "Packet listing sent to system printer.",
            parent=self.winfo_toplevel())
        else:
            messagebox.showerror("Print Failed", f"Could not print:\n{msg}",
            parent=self.winfo_toplevel())

    # ------------------------------------------------------------------
    # Internal – browse callback
    # ------------------------------------------------------------------

    def _on_browse(self) -> None:
        """
        Open native OS file-chooser dialog, then delegate to load_file().

        References
        ----------
        [1] tkinter.filedialog.askopenfilename
        """
        path = filedialog.askopenfilename(
            title="Select PCAP / PCAPNG file",
            filetypes=[
                ("PCAP files",       "*.pcap"),
                ("PCAPNG files",     "*.pcapng"),
                ("All PCAP formats", "*.pcap *.pcapng"),
            ],
            parent=self.winfo_toplevel())
        if path:
            self.load_file(path)

    def _set_busy(self, busy: bool) -> None:
        """
        Show or clear a 'busy' mouse cursor on the application window.

        Uses the standard Tk "watch" cursor (hourglass / spinning wheel on
        Windows/macOS) so the user gets a recognised processing indicator
        during potentially slow operations (file load, on-demand packet
        re-read, export, print). Safe to call from the main thread only.
        """
        try:
            top = self.winfo_toplevel()
            top.configure(cursor="watch" if busy else "")
            top.update_idletasks()   # apply the cursor immediately
        except Exception:            # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # Per-protocol row colour coding (Module 01)
    # ------------------------------------------------------------------

    # (base tint, emphasis) background pairs - subtle by default, brighter
    # when that protocol is selected. Chosen to read on the dark tree.
    _PROTO_PALETTE = [
        ("#3a2a2a", "#7a3b3b"), ("#26323f", "#3b6a9a"),
        ("#26362b", "#3b7a4a"), ("#3a352a", "#8a6a2b"),
        ("#312a3a", "#6b3b8a"), ("#26363a", "#3b7a7a"),
        ("#3a2a34", "#9a3b6a"), ("#34382a", "#6a7a2b"),
    ]

    def _proto_tag(self, proto: str) -> str:
        """Tag name for `proto`, assigning it a colour the first time seen."""
        if not proto:
            return ""
        colours = getattr(self, "_proto_colours", None)
        if colours is None:
            colours = self._proto_colours = {}
        tag = "p_" + proto
        if proto not in colours:
            base, bright = self._PROTO_PALETTE[len(colours) % len(self._PROTO_PALETTE)]
            colours[proto] = (base, bright)
            try:
                self._tree.tag_configure(tag, background=base)
            except Exception:                          # noqa: BLE001
                pass
        return tag

    def _row_tags(self, row: dict) -> tuple:
        # Only shade rows that actually carry a time field - the ones that
        # support the analysis - so they stand out from the rest.
        if not row.get("has_time"):
            return ()
        tag = self._proto_tag(row.get("OT", "") or "")
        return (tag,) if tag else ()

    def _emphasize_protocol(self, proto: str) -> None:
        """Brighten every row of `proto`; return the others to their tint."""
        for p, (base, bright) in getattr(self, "_proto_colours", {}).items():
            try:
                self._tree.tag_configure(
                    "p_" + p, background=(bright if p == proto else base))
            except Exception:                          # noqa: BLE001
                pass

    def _on_tree_select(self, _event=None) -> None:
        sel = self._tree.selection()
        if not sel:
            return
        try:
            tags = self._tree.item(sel[0], "tags")
        except Exception:                              # noqa: BLE001
            return
        proto = next((t[2:] for t in tags if t.startswith("p_")), "")
        self._emphasize_protocol(proto)

    def _build_legend(self) -> None:
        """(Re)build the colour->protocol legend under the filter bar."""
        try:
            for w in self._legend.winfo_children():
                w.destroy()
        except Exception:                              # noqa: BLE001
            return
        protos = sorted(getattr(self, "_proto_colours", {}))
        if not protos:
            return
        ttk.Label(self._legend, text="Time-evidence rows:",
                  font=FONT_UI_SMALL, foreground="#8b949e").grid(
                      row=0, column=0, padx=(0, 6))
        for i, p in enumerate(protos):
            base, _ = self._proto_colours[p]
            tk.Label(self._legend, text=f" {p} ", bg=base, fg="#e6edf3",
                     font=FONT_UI_SMALL).grid(row=0, column=i + 1, padx=2)

    def _on_row_double_click(self, event) -> None:
        """
        Open a child detail window for the double-clicked packet.

        The row's "#" column gives the 1-based packet index, which is
        re-read from the file on demand (get_packet_at) so the full
        Scapy packet object is available for field/hex inspection without
        keeping every packet resident in memory. The re-read runs
        synchronously, so a busy cursor is shown while it proceeds.

        References
        ----------
        modules.file_loader.PacketDetailWindow
        """
        item = self._tree.identify_row(event.y)
        if not item:
            return
        vals = self._tree.item(item, "values")
        if not vals:
            return
        try:
            seq = int(str(vals[0]).strip())
        except (ValueError, TypeError):
            return

        if not self.current_file_path:
            messagebox.showinfo("Packet Detail", "No file is currently loaded.",
            parent=self.winfo_toplevel())
            return

        self._set_busy(True)
        try:
            pkt = get_packet_at(self.current_file_path, seq)
        finally:
            self._set_busy(False)

        if pkt is None:
            messagebox.showerror(
                "Packet Detail",
                f"Could not read packet #{seq}.\n\n"
                "Scapy may be unavailable, or the file has changed on disk.",
            parent=self.winfo_toplevel())
            return

        proto = ""
        try:
            if 0 <= seq - 1 < len(self.packet_rows):
                proto = self.packet_rows[seq - 1].get("OT", "") or ""
        except Exception:                              # noqa: BLE001
            proto = ""

        # Confirmed embedded-epoch locations for this protocol plus the
        # cross-flow "Embedded (deep scan)" finding, so the window can point
        # straight at the bytes behind the Module 05 verdict.
        locs = list(getattr(self, "_field_locs", {}).get(proto, []))
        for k, v in getattr(self, "_field_locs", {}).items():
            if k.startswith("Embedded"):
                locs += v

        PacketDetailWindow(
            self.winfo_toplevel(), pkt, seq,
            Path(self.current_file_path).name,
            protocol=proto, field_locations=locs,
        )

    # ------------------------------------------------------------------
    # Internal – background packet loader
    # ------------------------------------------------------------------

    def _load_packets_thread(self, file_path: str, sample_percent: float = 5.0) -> None:
        """
        Load packets from file_path in a background thread.

        Batches rows into chunks and schedules GUI updates on the
        Tkinter main thread via self.after() to avoid cross-thread
        widget access (which is not thread-safe in Tkinter).

        Parameters
        ----------
        file_path : str
            Validated PCAP/PCAPNG file path.

        References
        ----------
        [3] Scapy PcapReader
        [9] threading – daemon thread, GUI update via widget.after()
        """
        BATCH_SIZE = 500   # rows per GUI-update cycle

        # Passive protocol-recognition engine (Module 03). Runs in the
        # same streaming pass as the packet viewer, so recognition adds
        # no extra file read. None if the dissector module is unavailable.
        engine = (ProtocolEngine(sample_percent=sample_percent)
                  if ProtocolEngine is not None else None)

        try:
            from scapy.utils import PcapReader   # type: ignore

            batch = []
            total = 0
            ts_lo = ts_hi = None        # capture time window (epoch seconds)

            with PcapReader(file_path) as reader:
                for seq, pkt in enumerate(reader, start=1):
                    row = _packet_to_row(pkt, seq)
                    total += 1

                    # Track the capture's own time window, so the time-field
                    # deep scan can validate embedded-timestamp candidates
                    # against when this capture was actually taken.
                    try:
                        t = float(pkt.time)
                        if t > 0:
                            ts_lo = t if ts_lo is None else min(ts_lo, t)
                            ts_hi = t if ts_hi is None else max(ts_hi, t)
                    except Exception:               # noqa: BLE001
                        pass

                    # Passive inspection – read-only, never emits traffic.
                    # observe() hands back the OT protocol it attributed to
                    # this packet (via its flow), or None. We stash it on the
                    # row so the viewer can filter by recognised OT protocol,
                    # not just by the Scapy layer name (which is only "TCP"/
                    # "UDP" for the protocols Scapy doesn't natively decode).
                    if engine is not None:
                        row["OT"] = engine.observe(pkt) or ""
                    else:
                        row["OT"] = ""

                    # Mark whether THIS packet actually carries a locatable time
                    # field, so Module 01 can colour only the rows that hold the
                    # evidence (not every packet of a protocol). Skip the TCP/IP
                    # catch-all: its single-packet epoch guesses are too noisy to
                    # flag per row (that evidence is a capture-level deep-scan
                    # finding, shown in Module 05 instead).
                    ot = row["OT"]
                    if _has_time_evidence is not None and ot and ot != "TCP/IP":
                        try:
                            row["has_time"] = _has_time_evidence(
                                ot, _pkt_payload(pkt))
                        except Exception:              # noqa: BLE001
                            row["has_time"] = False
                    else:
                        row["has_time"] = False

                    # For flows whose time (if any) is an EMBEDDED epoch rather
                    # than a structured field, record where a plausible epoch
                    # sits. Once the deep scan confirms the real offset, Module
                    # 01 colours exactly the rows that carry it (below). Only
                    # done for the non-structured cases, and bounded for speed.
                    row["_ep"] = ()
                    if (not row["has_time"] and _epoch_offsets is not None
                            and ot):
                        try:
                            row["_ep"] = _epoch_offsets(_pkt_payload(pkt),
                                                        limit=64, cap=6)
                        except Exception:              # noqa: BLE001
                            row["_ep"] = ()

                    batch.append(row)

                    if len(batch) >= BATCH_SIZE:
                        # Schedule GUI insertion on the main thread
                        self.after(0, self._insert_batch, list(batch), total, False)
                        batch = []

            # Publish protocol-recognition results to the GUI panel, and
            # keep the IP-conversation tally for the network map.
            if engine is not None:
                self.after(0, self._publish_protocols, engine.summary())
                self.after(0, self._store_tally, engine.conversation_tally())
                self.after(0, self._store_host_inventory, engine.host_inventory())

                # Capture the inputs the time-field analysis needs. The
                # analysis itself runs in its OWN thread once the load has
                # finished (see _on_load_complete), so a slow scan can never
                # block the packet load from completing, and the time panel
                # gets its own visible "analysing…" spinner.
                cap_window = (ts_lo, ts_hi) if (ts_lo and ts_hi) else None
                _analysable = engine.analysable_names()
                _low_conf = {n for n in _analysable
                             if not engine.is_recognised(n)}
                self._pending_time_inputs = (
                    sample_percent,
                    _analysable,
                    engine.protocol_samples(),
                    engine.raw_samples(),
                    cap_window,
                    _low_conf,
                )
                try:
                    _counts = {k: len(v) for k, v in engine.protocol_samples().items()}
                    _log.info("Load finished: %d packets; analysable=%s "
                              "(low-confidence=%s); samples=%s; raw=%d; window=%s",
                              total, _analysable, sorted(_low_conf), _counts,
                              len(engine.raw_samples()),
                              "set" if cap_window else "none")
                except Exception:                  # noqa: BLE001
                    pass

            # Final partial batch
            if batch:
                self.after(0, self._insert_batch, batch, total, True)
            else:
                self.after(0, self._on_load_complete, total)

        except ImportError:
            self.after(0, self._set_busy, False)
            self.after(
                0, self._progress_var.set,
                "Scapy not installed. Run: pip install scapy"
            )
        except Exception as exc:                  # noqa: BLE001
            self.after(0, self._set_busy, False)
            self.after(0, self._progress_var.set, f"Read error: {exc}")

    def _insert_batch(self, batch: list, total_so_far: int, final: bool) -> None:
        """
        Insert a batch of packet rows into the Treeview widget.

        Must be called on the Tkinter main thread (via self.after()).

        Parameters
        ----------
        batch : list[dict]
            Rows to insert.
        total_so_far : int
            Running total of packets processed (for status label).
        final : bool
            True when this is the last batch.
        """
        sel = self._proto_filter.get()
        for row in batch:
            self.packet_rows.append(row)
            # Honour the active filter as rows stream in.
            if self._row_matches(row, sel):
                self._tree.insert("", "end", iid=str(row["#"]),
                                  values=self._row_values(row),
                                  tags=self._row_tags(row))

        self._progress_var.set(
            f"  Loaded {total_so_far:,} packets…"
            if not final
            else f"  ✓  {total_so_far:,} packets loaded."
        )

        if final:
            self._refresh_filter_values()
            self._on_load_complete(total_so_far)

    def _on_load_complete(self, total: int) -> None:
        """Called on the main thread when all packets have been inserted."""
        self._set_busy(False)
        self._progress_var.set(f"  ✓  {total:,} packets loaded. Ready.")

        # Now that the load is done, run the time-field analysis in its own
        # thread, with a visible spinner on the panel. This keeps a slow scan
        # off the load path and gives the user clear activity feedback.
        if self._pending_time_inputs is not None:
            inputs = self._pending_time_inputs
            self._pending_time_inputs = None
            self._start_time_analysis(*inputs)

    def _start_time_analysis(self, sample_percent, names,
                             proto_samples, raw_samples, capture_window=None,
                             low_conf_names=None) -> None:
        """Kick off the time-field analysis in a background thread."""
        low_conf_names = set(low_conf_names or ())
        if self.time_analysing_callback is not None:
            self.time_analysing_callback(True)        # panel shows spinner
        self._set_busy(True)
        self._progress_var.set(
            f"  Analysing time fields ({sample_percent:.0f}% sample)…"
        )
        _log.info("Time analysis starting: protocols=%s, sample_counts=%s, window=%s",
                  names, {k: len(v) for k, v in (proto_samples or {}).items()},
                  "set" if capture_window else "none")

        def worker():
            # Each stage is guarded on its own so that a failure in one (e.g.
            # the raw deep scan tripping on an odd payload) can NEVER discard
            # results already produced by another (e.g. the NTP analyser).
            results = []
            try:
                from modules.time_analysis import analyse_recognised, analyse_raw
            except Exception:                          # noqa: BLE001
                # The package __init__.py may be missing on disk (it then loads
                # as a namespace package and the functions "vanish"). The real
                # code lives in dispatcher.py, which imports fine regardless, so
                # fall back to it directly rather than failing the analysis.
                try:
                    from modules.time_analysis.dispatcher import (
                        analyse_recognised, analyse_raw)
                    _log.warning("modules/time_analysis/__init__.py is missing or "
                                 "incomplete; loaded dispatcher.py directly. "
                                 "Restore __init__.py to silence this.")
                except Exception:                      # noqa: BLE001
                    _log.exception("Could not import the time-analysis package")
                    self.after(0, self._finish_time_analysis, results)
                    return

            try:
                results = analyse_recognised(names, proto_samples, capture_window) or []
                # Flag results from merely-suspected protocols so the panel can
                # render them in red - they're worth showing but low-confidence.
                for r in results:
                    if r.protocol in low_conf_names:
                        r.low_confidence = True
                _log.info("Per-protocol analysis: %d result(s) -> %s",
                          len(results),
                          [(r.protocol, r.verdict,
                            "low" if r.low_confidence else "ok") for r in results])
            except Exception:                          # noqa: BLE001
                _log.exception("Per-protocol time analysis failed")
                results = []

            try:
                raw = analyse_raw(raw_samples, capture_window)
                if raw is not None:
                    results.append(raw)
                    _log.info("Deep scan added embedded result: %s", raw.verdict)
            except Exception:                          # noqa: BLE001
                _log.exception("Deep scan (analyse_raw) failed; keeping %d "
                               "earlier result(s)", len(results))

            self.after(0, self._finish_time_analysis, results)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_time_analysis(self, results) -> None:
        """Main-thread completion: stop the spinner and publish results."""
        self._set_busy(False)
        if self.time_analysing_callback is not None:
            self.time_analysing_callback(False)
        # If the file was closed while we were analysing, don't repopulate.
        if self.current_file_path is None:
            _log.info("Time analysis finished but file was closed; discarding.")
            return
        _log.info("Time analysis complete: %d result(s) published to panel -> %s",
                  len(results), [r.verdict for r in results])
        self._publish_time_analysis(results)
        self._colour_embedded_evidence(results)
        n = len(results)
        self._progress_var.set(
            f"  ✓  Time-field analysis complete — {n} item(s) assessed."
            if n else
            "  ✓  Time-field analysis complete — nothing time-bearing found."
        )

    def _colour_embedded_evidence(self, results) -> None:
        """
        After the analysis has confirmed WHICH offset an embedded epoch lives
        at, colour exactly the Module 01 rows that carry it (the deep-scan /
        "Embedded" and any protocol whose verdict came from an embedded field),
        and stash the field locations so the detail window can highlight them.
        Updates only the affected rows' tags - no full rebuild.
        """
        self._field_locs = {}
        per_proto: dict = {}     # protocol -> set(offsets)
        global_offs: set = set()  # from the cross-flow "Embedded (deep scan)"
        for r in results or []:
            locs = getattr(r, "field_locations", None) or []
            if not locs:
                continue
            self._field_locs[r.protocol] = locs
            offs = {l["offset"] for l in locs}
            if r.protocol.startswith("Embedded"):
                global_offs |= offs
            else:
                per_proto.setdefault(r.protocol, set()).update(offs)
        if not per_proto and not global_offs:
            return

        newly = []
        for row in self.packet_rows:
            if row.get("has_time"):
                continue
            ep = row.get("_ep")
            if not ep:
                continue
            eps = set(ep)
            if (eps & global_offs) or (eps & per_proto.get(row.get("OT", ""), set())):
                row["has_time"] = True
                newly.append(row)

        # Re-tag just the affected rows that are currently on screen (fast).
        for row in newly:
            iid = str(row["#"])
            try:
                if self._tree.exists(iid):
                    self._tree.item(iid, tags=self._row_tags(row))
            except Exception:                          # noqa: BLE001
                pass
        if newly:
            self._build_legend()
            _log.info("Coloured %d embedded-evidence row(s) at offsets %s",
                      len(newly), sorted(global_offs | set().union(
                          *per_proto.values()) if per_proto else global_offs))

    def _publish_protocols(self, summary) -> None:
        """
        Forward the passive protocol-recognition summary to the GUI panel.

        Runs on the Tkinter main thread (scheduled via self.after()).

        Parameters
        ----------
        summary : list[dict] | None
            Output of ProtocolEngine.summary(), or None to reset the
            panel when a file is closed.
        """
        if self.protocol_callback is not None:
            self.protocol_callback(summary)

    def _publish_time_analysis(self, results) -> None:
        """
        Forward Module 05 time-field analysis results to the time panel.

        Runs on the Tkinter main thread (scheduled via self.after()).

        Parameters
        ----------
        results : list[TimeAnalysis] | None
            One entry per recognised protocol, or [] / None to clear.
        """
        if self.time_analysis_callback is not None:
            self.time_analysis_callback(results)
        else:
            _log.warning("Time-field results ready but no panel callback is "
                         "wired; %d result(s) not displayed.",
                         len(results) if results else 0)

    # ------------------------------------------------------------------
    # Internal – protocol filter + network-map tally
    # ------------------------------------------------------------------

    @staticmethod
    def _row_values(row: dict) -> tuple:
        """The Treeview column tuple for one packet row (order = _COLUMNS)."""
        return (
            row["#"], row["Timestamp_UTC"], row["Protocol"],
            row["Src"], row["Dst"], row["Len"], row["Info"],
        )

    def _row_matches(self, row: dict, sel: str) -> bool:
        """
        Does a row pass the current filter selection?

        "All" matches everything; an "OT · <name>" entry matches the OT
        protocol the engine attributed to the packet; anything else is a
        plain Scapy-layer match on the Protocol column.
        """
        if sel == "All":
            return True
        if sel.startswith("OT · "):
            return row.get("OT", "") == sel[len("OT · "):]
        return row["Protocol"] == sel

    def _refresh_filter_values(self) -> None:
        """
        Repopulate the filter dropdown. Two groups: the recognised OT
        protocols (prefixed "OT ·", since those packets show only "TCP"/
        "UDP" in the Protocol column), then the plain Scapy layer names.
        Keeps the current selection if it still exists.
        """
        ot_protos    = sorted({r.get("OT", "") for r in self.packet_rows if r.get("OT")})
        layer_protos = sorted({r["Protocol"] for r in self.packet_rows})
        values = ["All"]
        values += [f"OT · {p}" for p in ot_protos]
        values += layer_protos

        self._proto_combo.configure(values=tuple(values))
        if self._proto_filter.get() not in values:
            self._proto_filter.set("All")
        self._update_filter_count()
        self._build_legend()

    def _apply_filter(self) -> None:
        """
        Rebuild the listing showing only rows that match the chosen filter.
        The full set always lives in self.packet_rows; the Treeview is just
        the current view of it.
        """
        self._set_busy(True)
        try:
            sel = self._proto_filter.get()
            self._clear_tree()
            for row in self.packet_rows:
                if self._row_matches(row, sel):
                    self._tree.insert("", "end", iid=str(row["#"]),
                                      values=self._row_values(row),
                                      tags=self._row_tags(row))
            # If the filter names a protocol, emphasise its rows.
            picked = sel[len("OT · "):] if sel.startswith("OT · ") else ""
            self._emphasize_protocol(picked)
        finally:
            self._set_busy(False)
        self._update_filter_count()

    def _update_filter_count(self) -> None:
        """Update the little 'N of M' caption beside the filter dropdown."""
        total = len(self.packet_rows)
        sel = self._proto_filter.get()
        if sel == "All":
            self._filter_count_var.set(f"{total:,} packets" if total else "")
        else:
            shown = sum(1 for r in self.packet_rows if self._row_matches(r, sel))
            label = sel[len("OT · "):] if sel.startswith("OT · ") else sel
            self._filter_count_var.set(f"{shown:,} of {total:,} — {label}")

    def _store_tally(self, tally) -> None:
        """Keep the IP-conversation tally from the engine (for the map)."""
        self._conversation_tally = tally or []

    def conversation_tally(self) -> list:
        """Public: IP-conversation tally from the most recent load."""
        return self._conversation_tally

    def _store_host_inventory(self, hosts) -> None:
        """Keep the per-host facts from the engine (for the asset inventory)."""
        self._host_inventory = hosts or {}

    def host_inventory(self) -> dict:
        """Public: per-host facts from the most recent load."""
        return self._host_inventory

    # ------------------------------------------------------------------
    # Internal – widget helpers
    # ------------------------------------------------------------------

    def _clear_tree(self) -> None:
        """Remove all rows from the Treeview."""
        for item in self._tree.get_children():
            self._tree.delete(item)

    def _write_meta_text(self, content: str) -> None:
        """Replace all text in the read-only metadata widget."""
        self._meta_text.configure(state="normal")
        self._meta_text.delete("1.0", "end")
        self._meta_text.insert("1.0", content)
        self._meta_text.configure(state="disabled")

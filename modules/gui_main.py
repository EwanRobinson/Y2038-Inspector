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
modules/gui_main.py
===================
Y2038 Inspector – GUI Main Application Window

Description:
    Defines Y2038InspectorApp, the root Tkinter application class.

    Window structure:
      ┌──────────────────────────────────────────────────────────────┐
      │  Menu bar: File (Open / Print / Save As CSV / Close / Exit) │
      ├──────────────────────────────────────────────────────────────┤
      │  Compact single-line ASCII art header (half-height)         │
      ├──────────────────────────────────────────────────────────────┤
      │  ▶ How-To / Overview  (collapsible toggle)                  │
      ├──────────────────────────────────────────────────────────────┤
      │  Module 01 – PCAP File Loader / Packet Viewer               │
      │  (scrollable canvas area; future modules added below)       │
      ├──────────────────────────────────────────────────────────────┤
      │  Status bar (version | message | academic notice)           │
      └──────────────────────────────────────────────────────────────┘

    Menu bar (File menu) actions:
      Open…          – browse for PCAP/PCAPNG via file dialog
      ─────────
      Print          – send current packet listing to system printer
      Save As › CSV  – export packet listing as comma-separated file
      ─────────
      Close          – clear the current file from the viewer
      ─────────
      Exit           – quit Y2038 Inspector (with confirmation)

    The ASCII art header uses a compact two-line form (half the height
    of the v0.1 block font) so the viewer panel gains vertical space.

Author:      Ewan Robinson
Module:      GUI Main
Version:     Imported from y2038_inspector.VERSION

References:
    [1]  tkinter documentation:
         https://docs.python.org/3/library/tkinter.html
    [2]  tkinter.ttk themed widgets:
         https://docs.python.org/3/library/tkinter.ttk.html
    [3]  tk.Menu – menubar construction:
         https://docs.python.org/3/library/tkinter.html#tkinter.Menu
    [4]  tk.Canvas scrollable frame pattern:
         https://tkdocs.com/tutorial/canvas.html
    [5]  ttk.Style configuration:
         https://docs.python.org/3/library/tkinter.ttk.html#tkinter.ttk.Style
    [6]  Tkinter colour reference:
         https://www.tcl.tk/man/tcl8.6/TkLib/GetColor.htm
    [7]  tk.Tk.protocol WM_DELETE_WINDOW:
         https://docs.python.org/3/library/tkinter.html#tkinter.Tk.protocol
"""

import tkinter as tk
from tkinter import messagebox, ttk
from typing import Optional

# Shared constants
try:
    from y2038_inspector import (
        ASCII_ART, BANNER, HOWTO_TEXT, TOOL_NAME, VERSION
    )
except ModuleNotFoundError:
    VERSION    = "0.12.8"
    TOOL_NAME  = "Y2038 Inspector"
    ASCII_ART  = "(run from project root to see ASCII art)"
    BANNER     = "Y2038 Inspector"
    HOWTO_TEXT = "How-to text unavailable in standalone mode."

from modules.file_loader import FileLoaderFrame

# Module 03 registry – used to enumerate protocols for the GUI panel.
# Guarded so the window still builds if the dissector module is absent.
try:
    from modules.protocol_dissector import (
        DISSECTORS as _DISSECTORS,
        RECOGNISE_THRESHOLD,
    )
except Exception:                                  # noqa: BLE001
    _DISSECTORS = []
# HERE IT IS!!! 
    RECOGNISE_THRESHOLD = 0.50


# ---------------------------------------------------------------------------
# COLOUR PALETTE & FONTS
# ---------------------------------------------------------------------------
# The palette and the two font families live in modules.theme so gui_main and
# file_loader share one source of truth (change the theme in one place).

from modules.theme import (
    COLOURS,
    FONT_UI, FONT_UI_SMALL, FONT_UI_BOLD, FONT_UI_TITLE,
    FONT_MONO, FONT_MONO_BOLD,
)

# The header logo is the 4-row block wordmark assembled in the launcher
# (the single source of truth for VERSION). gui_main simply renders
# ASCII_ART in a slim height=4 tk.Text strip.
# See y2038_inspector._build_ascii_art().
_HEADER_ART = ASCII_ART


# ---------------------------------------------------------------------------
# OT PROTOCOL RECOGNITION PANEL  (Module 03 – passive)
# ---------------------------------------------------------------------------

_STATUS_LAMP = {"recognised": "●", "suspected": "◐", "absent": "○"}


def _status_colour(status: str) -> str:
    """Map a recognition status to a palette colour."""
    return {
        "recognised": COLOURS["fg_accent"],
        "suspected":  COLOURS["fg_amber"],
        "absent":     COLOURS["fg_dim"],
    }.get(status, COLOURS["fg_dim"])


def _front(win, parent) -> None:
    """
    Keep a child window in front of its parent (transient ties it to the
    parent so the window manager won't drop it behind; a brief topmost pin
    plus lift/focus bring it forward on open). Used for every child window so
    none can be lost behind the main window.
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


class CollapsibleSection(tk.Frame):
    # A titled section with a >/v toggle bar that shows or hides its body -
    # the same collapse idea as the How-To panel, reused for every module so
    # the window can be tidied down to just the part you're working on.
    # Callers drop their content into `self.body`.

    def __init__(self, parent, title, start_open=True, **kw):
        super().__init__(parent, bg=COLOURS["bg_dark"], **kw)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)           # body can stretch
        self._title = title
        self._open = start_open

        self._btn = tk.Button(
            self, text="", command=self.toggle, anchor="w",
            bg=COLOURS["bg_mid"], fg=COLOURS["fg_accent"],
            activebackground=COLOURS["bg_mid"],
            activeforeground=COLOURS["fg_primary"],
            font=FONT_UI_BOLD,
            relief="flat", bd=0, padx=8, pady=3, cursor="hand2",
        )
        self._btn.grid(row=0, column=0, sticky="ew")

        self.body = tk.Frame(self, bg=COLOURS["bg_dark"])
        self.body.columnconfigure(0, weight=1)
        self._refresh()

    def toggle(self):
        self._open = not self._open
        self._refresh()

    def set_open(self, is_open):
        self._open = bool(is_open)
        self._refresh()

    def _refresh(self):
        # A filled/hollow chevron makes the open state obvious at a glance.
        arrow = "\u25bc" if self._open else "\u25b6"
        self._btn.configure(text=f"{arrow}  {self._title}")
        if self._open:
            self.body.grid(row=1, column=0, sticky="nsew")
        else:
            self.body.grid_remove()


class ProtocolPanel(ttk.LabelFrame):
    """
    Scored GUI panel reporting which OT protocols were passively
    recognised, with a confidence score and packet/flow counts.

    One row per registered protocol in a Treeview:

        ● Modbus/TCP   IP · TCP/502    0.85   1,204   3
        ◐ DNP3/TCP     IP · TCP/20000  0.45      12   1
        ○ BACnet/IP    IP · UDP/47808    —        0   —

    Lamp:  ● recognised (green) · ◐ suspected (amber) · ○ absent (dim).
    Double-clicking a row opens an EvidenceWindow listing the exact
    differentiators that fired for that protocol.

    The panel is purely a viewer: it consumes ProtocolEngine.summary()
    and never touches the network.

    Parameters
    ----------
    parent : tk.Widget
    protocols : list[dict]
        One entry per protocol, each with keys 'name' and 'hint'.
    """

    def __init__(self, parent: tk.Widget, protocols: list, **kwargs) -> None:
        # No LabelFrame title: the collapsible section bar carries the module
        # name, so setting one here only to blank it later is avoided.
        super().__init__(parent, **kwargs)
        self._protocols = protocols
        self._summary_by_name: dict = {}     # name -> summary dict
        self._build()
        self.update_from_summary(None)       # initial "no file" state

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)

        self._summary_var = tk.StringVar(value="")
        tk.Label(
            self, textvariable=self._summary_var,
            bg=COLOURS["bg_mid"], fg=COLOURS["fg_accent"],
            font=FONT_UI_BOLD, anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=10, pady=(8, 1))

        tk.Label(
            self, text="Double-click a protocol row to view the evidence.",
            bg=COLOURS["bg_mid"], fg=COLOURS["fg_dim"],
            font=FONT_UI_SMALL, anchor="w",
        ).grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 4))

        wrap = tk.Frame(self, bg=COLOURS["bg_mid"])
        wrap.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 8))
        wrap.columnconfigure(0, weight=1)

        self._tree = ttk.Treeview(
            wrap, columns=("hint", "score", "packets", "flows"),
            show="tree headings",
            height=max(len(self._protocols), 1),
        )
        self._tree.heading("#0",      text="Protocol")
        self._tree.heading("hint",    text="TCP/IP signal")
        self._tree.heading("score",   text="Score")
        self._tree.heading("packets", text="Packets")
        self._tree.heading("flows",   text="Flows")
        self._tree.column("#0",      width=170, anchor="w",      minwidth=120)
        self._tree.column("hint",    width=150, anchor="w",      minwidth=100)
        self._tree.column("score",   width=70,  anchor="center", minwidth=55)
        self._tree.column("packets", width=85,  anchor="e",      minwidth=60)
        self._tree.column("flows",   width=65,  anchor="e",      minwidth=50)

        self._tree.tag_configure("recognised", foreground=COLOURS["fg_accent"])
        self._tree.tag_configure("suspected",  foreground=COLOURS["fg_amber"])
        self._tree.tag_configure("absent",     foreground=COLOURS["fg_dim"])

        self._tree.grid(row=0, column=0, sticky="ew")
        self._tree.bind("<Double-1>", self._on_evidence)

    def update_from_summary(self, summary) -> None:
        """
        Refresh the panel from a ProtocolEngine.summary() result.

        Parameters
        ----------
        summary : list[dict] | None
            None (or empty) resets the panel to its "no file" state.
        """
        self._tree.delete(*self._tree.get_children())
        self._summary_by_name = {}

        if not summary:
            for proto in self._protocols:
                self._tree.insert(
                    "", "end", iid=proto["name"],
                    text=f"○ {proto['name']}",
                    values=(proto.get("hint", ""), "—", "—", "—"),
                    tags=("absent",),
                )
            self._summary_var.set(
                "No file loaded — open a PCAP to scan for OT protocols."
            )
            return

        recognised = []
        any_packets = False
        for row in summary:
            self._summary_by_name[row["name"]] = row
            status = row.get("status", "absent")
            lamp = _STATUS_LAMP.get(status, "○")
            pkts = row.get("packets", 0)
            any_packets = any_packets or pkts > 0
            score_s = f"{row['score']:.2f}" if pkts > 0 else "—"
            pkts_s  = f"{pkts:,}" if pkts > 0 else "0"
            flows   = row.get("flows", 0)
            flows_s = f"{flows:,}" if flows > 0 else "—"

            self._tree.insert(
                "", "end", iid=row["name"],
                text=f"{lamp} {row['name']}",
                values=(row.get("hint", ""), score_s, pkts_s, flows_s),
                tags=(status,),
            )
            if status == "recognised":
                recognised.append(row["name"])

        if recognised:
            msg = "Recognised:  " + ",  ".join(recognised)
            if len(recognised) == 2:
                # Two protocols on their own usually aren't two independent
                # stacks - one is typically carried on, or derived from, the
                # other (an application protocol over its transport, or a
                # variant of a base protocol). Point at the likely base: the
                # one seen in more packets, or TCP/IP if it's one of the two.
                counts = {n: self._summary_by_name.get(n, {}).get("packets", 0)
                          for n in recognised}
                base = max(recognised, key=lambda n: counts.get(n, 0))
                if "TCP/IP" in recognised:
                    base = "TCP/IP"
                deriv = next(n for n in recognised if n != base)
                msg += (f"    \u00b7  only 2 protocols — {deriv} is most likely "
                        f"layered on / derived from {base} (the base), not a "
                        f"separate stack.")
            self._summary_var.set(msg)
        elif any_packets:
            self._summary_var.set(
                "Suspected only — no protocol crossed the recognition threshold."
            )
        else:
            self._summary_var.set(
                "No known OT protocols recognised in this capture."
            )

    def _on_evidence(self, event) -> None:
        """Open the EvidenceWindow for the double-clicked protocol row."""
        item = self._tree.identify_row(event.y)
        if not item:
            return
        EvidenceWindow(
            self.winfo_toplevel(), item, self._summary_by_name.get(item)
        )


class EvidenceWindow(tk.Toplevel):
    """
    Child window detailing the recognition evidence for one protocol:
    status, confidence score, packet/flow counts, and the list of
    differentiators ("signals") that fired on the strongest packet.

    Parameters
    ----------
    parent : tk.Widget
    name : str
        Protocol display name.
    row : dict | None
        The protocol's entry from ProtocolEngine.summary() (None if the
        panel has no data yet).
    """

    def __init__(self, parent, name: str, row: Optional[dict]) -> None:
        super().__init__(parent)
        self.title(f"Evidence – {name}")
        self.configure(bg=COLOURS["bg_dark"])
        self.geometry("580x480")
        self.minsize(440, 340)
        self._build(name, row or {})
        _front(self, parent)
        self.bind("<Escape>", lambda _e: self.destroy())

    def _build(self, name: str, row: dict) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        status = row.get("status", "absent")
        lamp   = _STATUS_LAMP.get(status, "○")
        colour = _status_colour(status)

        tk.Label(
            self, text=f"{lamp}  {name}  —  {status.upper()}",
            bg=COLOURS["bg_mid"], fg=colour,
            font=FONT_UI_TITLE, anchor="w", padx=10, pady=8,
        ).grid(row=0, column=0, sticky="ew")

        packets = row.get("packets", 0)
        if packets > 0:
            metrics = (
                f"Confidence score : {row.get('score', 0.0):.2f} / 1.00 "
                f"(threshold {RECOGNISE_THRESHOLD:.2f})\n"
                f"Confirming check : {'yes' if row.get('confirmed') else 'no'}\n"
                f"Matching packets : {packets:,}\n"
                f"Matching flows   : {row.get('flows', 0):,}\n"
                f"Protocol         : {row.get('description', '')}"
            )
        else:
            desc = row.get("description", "")
            metrics = f"{desc}\n\nNot observed in this capture."

        tk.Label(
            self, text=metrics,
            bg=COLOURS["bg_dark"], fg=COLOURS["fg_primary"],
            font=("Courier New", 9), justify="left", anchor="w",
            padx=10, pady=6,
        ).grid(row=1, column=0, sticky="ew")

        sf = ttk.LabelFrame(
            self, text="  Differentiators that fired (strongest packet)  "
        )
        sf.grid(row=2, column=0, sticky="nsew", padx=8, pady=(4, 4))
        sf.rowconfigure(0, weight=1)
        sf.columnconfigure(0, weight=1)

        txt = tk.Text(
            sf, bg=COLOURS["bg_dark"], fg=COLOURS["fg_primary"],
            font=("Courier New", 9), wrap="word", bd=0, relief="flat",
        )
        sb = ttk.Scrollbar(sf, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")

        signals = row.get("signals") or []
        if signals:
            for sig in signals:
                txt.insert("end", f"  •  {sig}\n")
        else:
            txt.insert("end", "  (no differentiators fired)\n")

        txt.insert(
            "end",
            "\nLegend\n"
            "  ● recognised – a confirming check (structural length / CRC /\n"
            "    UUID / connection-setup) succeeded AND the score met the\n"
            "    threshold.\n"
            "  ◐ suspected  – some evidence (port / magic byte) but no\n"
            "    confirming check. Treat with caution; a non-standard port\n"
            "    or a coincidental byte can produce this.\n"
            "  ○ absent     – no evidence in the capture.\n",
        )
        txt.configure(state="disabled")

        btns = tk.Frame(self, bg=COLOURS["bg_dark"])
        btns.grid(row=3, column=0, sticky="e", padx=8, pady=(0, 8))
        ttk.Button(btns, text="Close", command=self.destroy, width=10).grid(
            row=0, column=0
        )


# ---------------------------------------------------------------------------
# TIME-FIELD ANALYSIS PANEL  (Module 05)
# ---------------------------------------------------------------------------

class Tooltip:
    """
    A small hover pop-up hint for any widget.

    Tkinter has no built-in tooltip, so this is the usual minimal pattern:
    after a short hover, show a borderless Toplevel just below the widget;
    hide it on leave or click. Used here to warn that a higher time-analysis
    sample percentage means more packets to scan - and so a longer wait on
    big captures.
    """

    def __init__(self, widget, text: str, delay: int = 400) -> None:
        self.widget = widget
        self.text = text
        self.delay = delay
        self._after_id = None
        self._tip = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _e=None) -> None:
        self._cancel()
        self._after_id = self.widget.after(self.delay, self._show)

    def _show(self) -> None:
        if self._tip is not None:
            return
        try:
            x = self.widget.winfo_rootx() + 14
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        except Exception:                          # noqa: BLE001
            return
        self._tip = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)               # no title bar / border
        tw.wm_geometry(f"+{x}+{y}")
        tk.Label(
            tw, text=self.text, justify="left",
            bg=COLOURS["menu_bg"], fg=COLOURS["fg_primary"],
            relief="solid", borderwidth=1,
            font=FONT_UI_SMALL, padx=6, pady=4, wraplength=340,
        ).pack()

    def _hide(self, _e=None) -> None:
        self._cancel()
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None

    def _cancel(self) -> None:
        if self._after_id is not None:
            try:
                self.widget.after_cancel(self._after_id)
            except Exception:                      # noqa: BLE001
                pass
            self._after_id = None


_VERDICT_COLOUR = {
    "vulnerable":     "#ff5555",
    "rollover-2036":  "#ff8c2b",     # orange — a flagged 2036 rollover
    "potential":      COLOURS["fg_amber"],
    "not-vulnerable": COLOURS["fg_accent"],
    "unknown":        COLOURS["fg_dim"],
}
_VERDICT_LABEL = {
    "vulnerable":     "Y2038 VULNERABLE",
    "rollover-2036":  "Y2036 ROLLOVER",
    "potential":      "Y2038 potential",
    "not-vulnerable": "not vulnerable",
    "unknown":        "unknown",
}
# Severity for picking the headline summary (higher = more urgent).
_VERDICT_SEVERITY = {
    "vulnerable": 4, "rollover-2036": 3, "potential": 2,
    "unknown": 1, "not-vulnerable": 0,
}


class TimeAnalysisPanel(ttk.LabelFrame):
    """
    Shows, per recognised protocol, how that protocol carries time and
    whether that adds up to Y2036/Y2038 rollover exposure. One row per protocol;
    click a row for the full reasoning.

    It's fed TimeAnalysis objects from Module 05 (modules.time_analysis) -
    it only displays them, it doesn't compute anything itself.
    """

    def __init__(self, parent: tk.Widget, **kwargs) -> None:
        # Title lives in the collapsible section bar (see _build_module_*).
        super().__init__(parent, **kwargs)
        self._by_protocol: dict = {}     # protocol -> TimeAnalysis
        self._analysing = False
        self._spin_after = None
        self._spin_i = 0
        self._build()
        self.update_from_results(None)

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)

        # One-line header: the verdict summary sits on the left and expands,
        # the sample-size control hugs the right. Keeping them on a single row
        # (instead of stacked) leaves the results tree the vertical room to
        # show every recognised protocol at once.
        hdr = tk.Frame(self, bg=COLOURS["bg_mid"])
        hdr.grid(row=0, column=0, sticky="ew", padx=10, pady=(6, 2))
        hdr.columnconfigure(0, weight=1)

        self._summary_var = tk.StringVar(value="")
        self._summary_label = tk.Label(
            hdr, textvariable=self._summary_var,
            bg=COLOURS["bg_mid"], fg=COLOURS["fg_accent"],
            font=FONT_UI_BOLD, anchor="w", justify="left",
        )
        self._summary_label.grid(row=0, column=0, sticky="ew")
        # Wrap the verdict text within whatever width is left of the Sample
        # control, so a long summary no longer runs underneath the combobox.
        hdr.bind(
            "<Configure>",
            lambda e: self._summary_label.configure(
                wraplength=max(160, e.width - 170)),
        )

        tk.Label(
            hdr, text="Sample:", bg=COLOURS["bg_mid"],
            fg=COLOURS["fg_primary"], font=FONT_UI_SMALL,
        ).grid(row=0, column=1, sticky="e", padx=(10, 4))

        self._sample_var = tk.StringVar(value="5%")
        self._sample_combo = ttk.Combobox(
            hdr, textvariable=self._sample_var, state="readonly", width=6,
            values=("1%", "5%", "10%", "25%", "50%", "100%"),
        )
        self._sample_combo.grid(row=0, column=2, sticky="e")
        self._sample_combo.bind("<<ComboboxSelected>>", self._on_sample_change)

        # Hover hint spelling out the processing-time trade-off of a bigger
        # sample (it's applied to the next file opened, not retroactively).
        _tip = ("Percentage of each protocol's packets sampled for time-field "
                "analysis. Higher inspects more packets and is more likely to "
                "catch a mapped timestamp, but takes longer after a big capture "
                "loads. Applies to the next file you open.")
        Tooltip(self._sample_combo, _tip)

        tk.Label(
            self, text="Double-click a protocol for the full reasoning.",
            bg=COLOURS["bg_mid"], fg=COLOURS["fg_dim"],
            font=FONT_UI_SMALL, anchor="w",
        ).grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 4))

        wrap = tk.Frame(self, bg=COLOURS["bg_mid"])
        wrap.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 8))
        wrap.columnconfigure(0, weight=1)

        self._tree = ttk.Treeview(
            wrap, columns=("rep", "width", "split", "verdict"),
            show="tree headings", height=1,
        )
        self._tree.heading("#0",      text="Protocol")
        self._tree.heading("rep",     text="Time representation")
        self._tree.heading("width",   text="Bits")
        self._tree.heading("split",   text="Layout")
        self._tree.heading("verdict", text="Rollover")
        self._tree.column("#0",      width=120, anchor="w", minwidth=90)
        self._tree.column("rep",     width=340, anchor="w", minwidth=160)
        self._tree.column("width",   width=50,  anchor="center", minwidth=40)
        self._tree.column("split",   width=110, anchor="w", minwidth=70)
        self._tree.column("verdict", width=120, anchor="w", minwidth=90)

        for verdict, colour in _VERDICT_COLOUR.items():
            self._tree.tag_configure(verdict, foreground=colour)
        # Low-confidence rows are red whatever the verdict.
        self._tree.tag_configure("lowconf", foreground="#ff5555")

        self._tree.grid(row=0, column=0, sticky="ew")
        self._tree.bind("<Double-1>", self._on_reasoning)

    def get_sample_percent(self) -> float:
        """The user-chosen sample percentage as a float (default 5.0)."""
        try:
            return float(self._sample_var.get().replace("%", "").strip())
        except (ValueError, AttributeError):
            return 5.0

    def _on_sample_change(self, _event=None) -> None:
        """Warn (pop-up) when a heavy sample percentage is chosen."""
        pct = self.get_sample_percent()
        if pct >= 50:
            messagebox.showinfo(
                "Time-analysis sample",
                f"Sampling {pct:.0f}% of packets will analyse many more "
                "payloads.\n\nOn a large capture this can take noticeably "
                "longer to process after the file loads. Lower the percentage "
                "for a quicker result.\n\nThis applies to the next file you open.",
            parent=self.winfo_toplevel())

    _SPINNER = "|/-\\"      # plain ASCII so it renders in any font

    def set_analysing(self, on: bool) -> None:
        """
        Show (or hide) an animated 'analysing…' state. Called when the
        time-field analysis thread starts/finishes, so the panel always shows
        clear activity instead of sitting silently on its placeholder.
        """
        self._analysing = bool(on)
        if on:
            self._tree.delete(*self._tree.get_children())
            self._tree.configure(height=1)
            self._tree.insert(
                "", "end", iid="_busy", text="…",
                values=("Analysing time fields — please wait…", "", "", ""),
                tags=("unknown",),
            )
            self._spin_i = 0
            self._tick()
        else:
            self._cancel_spin()

    def _tick(self) -> None:
        if not self._analysing:
            return
        ch = self._SPINNER[self._spin_i % len(self._SPINNER)]
        self._spin_i += 1
        self._summary_var.set(f"  {ch}  Analysing time fields…")
        self._spin_after = self.after(150, self._tick)

    def _cancel_spin(self) -> None:
        self._analysing = False
        if self._spin_after is not None:
            try:
                self.after_cancel(self._spin_after)
            except Exception:                      # noqa: BLE001
                pass
            self._spin_after = None

    def update_from_results(self, results) -> None:
        """Refresh from a list of TimeAnalysis objects (or None to clear)."""
        self._cancel_spin()
        self._tree.delete(*self._tree.get_children())
        self._by_protocol = {}

        if not results:
            self._tree.configure(height=1)
            self._tree.insert("", "end", iid="_none",
                              text="—",
                              values=("Load a capture; analysis runs once a "
                                      "protocol is recognised.", "", "", ""),
                              tags=("unknown",))
            self._summary_var.set("No time-field analysis yet.")
            return

        self._tree.configure(height=max(1, len(results)))
        worst = "not-vulnerable"
        any_low = False
        for r in results:
            self._by_protocol[r.protocol] = r
            width = "—" if r.bit_width is None else str(r.bit_width)
            low = getattr(r, "low_confidence", False)
            any_low = any_low or low
            label = _VERDICT_LABEL.get(r.verdict, r.verdict)
            if low:
                label += "  (low confidence)"
            # A low-confidence result (protocol only suspected) is rendered in
            # red regardless of verdict, to flag that it's a weak match.
            row_tags = ("lowconf",) if low else (r.verdict,)
            self._tree.insert(
                "", "end", iid=r.protocol, text=("? " + r.protocol) if low else r.protocol,
                values=(r.representation, width, r.split, label),
                tags=row_tags,
            )
            if _VERDICT_SEVERITY.get(r.verdict, 0) > _VERDICT_SEVERITY.get(worst, 0):
                worst = r.verdict

        msg = {
            "vulnerable":     "Y2038-VULNERABLE time field found — see reasoning.",
            "rollover-2036":  "⚠ Y2036 ROLLOVER (NTP 32-bit seconds) found — "
                              "must be checked, see reasoning.",
            "potential":      "Potential Y2038 exposure found — see reasoning.",
            "unknown":        "Time representation undetermined for some protocols.",
            "not-vulnerable": "No epoch-rollover-exposed time fields in the "
                              "recognised protocols.",
        }[worst]
        if any_low:
            msg += "   (red = low-confidence / suspected protocol)"
        self._summary_var.set(msg)

    def _on_reasoning(self, event) -> None:
        item = self._tree.identify_row(event.y)
        if not item or item == "_none":
            return
        analysis = self._by_protocol.get(item)
        if analysis is not None:
            TimeReasoningWindow(self.winfo_toplevel(), analysis)


class TimeReasoningWindow(tk.Toplevel):
    """
    The 'why' behind a protocol's rollover (Y2036/Y2038) verdict: the fields, the
    decision facts, the ordered reasoning, and anything observed in the
    sampled packets.
    """

    def __init__(self, parent, analysis) -> None:
        super().__init__(parent)
        self.title(f"Time-field reasoning – {analysis.protocol}")
        self.configure(bg=COLOURS["bg_dark"])
        self.geometry("640x540")
        self.minsize(460, 360)
        self._build(analysis)
        _front(self, parent)
        self.bind("<Escape>", lambda _e: self.destroy())

    def _build(self, a) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        colour = _VERDICT_COLOUR.get(a.verdict, COLOURS["fg_dim"])
        tk.Label(
            self,
            text=f"{a.protocol}   —   {_VERDICT_LABEL.get(a.verdict, a.verdict).upper()}",
            bg=COLOURS["bg_mid"], fg=colour,
            font=FONT_UI_TITLE, anchor="w", padx=10, pady=8,
        ).grid(row=0, column=0, sticky="ew")

        facts = (
            f"Representation : {a.representation}\n"
            f"Bit width      : {'structured' if a.bit_width is None else a.bit_width}\n"
            f"Layout         : {a.split}\n"
            f"Epoch          : {a.epoch}\n"
            f"Unit           : {a.unit}\n"
            f"Confidence     : {a.confidence:.2f}"
        )
        tk.Label(
            self, text=facts, bg=COLOURS["bg_dark"], fg=COLOURS["fg_primary"],
            font=("Courier New", 9), justify="left", anchor="w", padx=10, pady=6,
        ).grid(row=1, column=0, sticky="ew")

        body = ttk.LabelFrame(self, text="  Reasoning & evidence  ")
        body.grid(row=2, column=0, sticky="nsew", padx=8, pady=(4, 4))
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)

        txt = tk.Text(
            body, bg=COLOURS["bg_dark"], fg=COLOURS["fg_primary"],
            font=("Courier New", 9), wrap="word", bd=0, relief="flat",
        )
        sb = ttk.Scrollbar(body, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")

        txt.tag_configure("pointer", foreground=COLOURS["fg_amber"],
                          font=("Courier New", 9, "bold"))
        txt.tag_configure("lowconf", foreground="#ff5555",
                          font=("Courier New", 9, "bold"))

        if getattr(a, "low_confidence", False):
            txt.insert("end",
                       "LOW CONFIDENCE — this protocol was only SUSPECTED (weak "
                       "recognition score or very few packets). The finding is "
                       "shown so it isn't missed, but treat it with caution and "
                       "confirm it before relying on it.\n\n", "lowconf")

        # Module 05 gives the general picture; the exact proving bytes live in
        # Module 01. Point the reader there rather than duplicating them here.
        txt.insert("end",
                   f"\u25ba For the exact bytes that prove this, double-click a "
                   f"{a.protocol} packet in the Module 01 packet list. The detail "
                   "window shades the time field(s) and explains each one.\n\n",
                   "pointer")

        txt.insert("end", "WHY THIS CONCLUSION\n\n")
        for line in a.reasoning:
            txt.insert("end", f"  \u2022 {line}\n")
        if a.evidence:
            txt.insert("end", "\nOBSERVED IN THE CAPTURE\n\n")
            for line in a.evidence:
                txt.insert("end", f"  \u2022 {line}\n")

        # Spell out the actual rollover boundary this verdict implies, so the
        # reader doesn't have to remember which date goes with which field.
        rollover = {
            "vulnerable":
                "A signed 32-bit Unix time_t overflows at 2038-01-19 03:14:07 "
                "UTC (0x7FFFFFFF); past that it wraps to a 1901 date.",
            "potential":
                "IF these bytes are a signed 32-bit Unix seconds count they "
                "overflow at 2038-01-19 03:14:07 UTC - confirm against the "
                "vendor/field map before treating it as certain.",
            "rollover-2036":
                "The 32-bit seconds-since-1900 field wraps at 2036-02-07 "
                "06:28:16 UTC (end of NTP era 0); era-unaware clients then "
                "mis-read the year. This is the 2036 problem, two years ahead "
                "of Y2038.",
            "not-vulnerable":
                "No signed 32-bit seconds-since-1970 field is in play here, so "
                "neither the 2038 nor the 2036 rollover applies to this "
                "representation.",
            "unknown":
                "The representation couldn't be pinned down, so no rollover "
                "date can be bounded from this capture yet.",
        }.get(a.verdict, "")
        if rollover:
            txt.insert("end", "\nROLLOVER BOUNDARY\n\n  \u2022 " + rollover + "\n")

        steps = {
            "vulnerable":
                "In scope: identify the device/firmware, confirm the field is "
                "signed 32-bit seconds, and plan remediation (64-bit time_t or "
                "vendor patch) before 2038.",
            "potential":
                "Verify the field against the device's register/field map; if "
                "it is a 32-bit Unix seconds clock, add it to the 2038 list.",
            "rollover-2036":
                "Confirm the NTP server and its clients are era-aware (NTPv4 "
                "era handling) or scheduled for replacement before Feb 2036 - "
                "ahead of the 2038 work.",
            "not-vulnerable":
                "No epoch-rollover action for this field; re-check if the "
                "vendor changes the time encoding.",
            "unknown":
                "Capture a window that includes the device's time reads (or "
                "raise the sample %) and re-run so the representation can be "
                "classified.",
        }.get(a.verdict, "")
        if steps:
            txt.insert("end", "\nWHAT TO CHECK NEXT\n\n  \u2022 " + steps + "\n")

        txt.configure(state="disabled")

        btns = tk.Frame(self, bg=COLOURS["bg_dark"])
        btns.grid(row=3, column=0, sticky="e", padx=8, pady=(0, 8))
        ttk.Button(btns, text="Close", command=self.destroy, width=10).grid(
            row=0, column=0
        )


# ---------------------------------------------------------------------------
# MAIN APPLICATION CLASS
# ---------------------------------------------------------------------------

class Y2038InspectorApp:
    """
    Root application class for Y2038 Inspector GUI.

    Parameters
    ----------
    root : tk.Tk
        Tkinter root window created by the launcher.

    Example
    -------
    >>> import tkinter as tk
    >>> from modules.gui_main import Y2038InspectorApp
    >>> root = tk.Tk()
    >>> app = Y2038InspectorApp(root)
    >>> root.mainloop()
    """

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self._configure_root()
        self._apply_styles()
        self._build_menu()
        self._build_header()
        self._build_howto_section()
        self._build_modules_area()
        self._build_module_protocol_panel()
        self._build_module_time_panel()
        self._build_module_file_loader()
        self._build_status_bar()

    # ------------------------------------------------------------------
    # Root window configuration
    # ------------------------------------------------------------------

    def _configure_root(self) -> None:
        """
        Configure root window: title, geometry, background, resize rules.

        References
        ----------
        [1] tk.Tk.geometry / configure
        """
        self.root.title(f"{TOOL_NAME}  –  v{VERSION}")
        self.root.geometry("1100x820")
        self.root.minsize(760, 580)
        self.root.configure(bg=COLOURS["bg_dark"])
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(3, weight=1)   # scrollable module area expands

        # Intercept the window-close (X) button to show confirmation
        # Reference: [7] tk.Tk.protocol
        self.root.protocol("WM_DELETE_WINDOW", self._on_exit)

    # ------------------------------------------------------------------
    # ttk Styling
    # ------------------------------------------------------------------

    def _apply_styles(self) -> None:
        """
        Apply dark-terminal theme to all ttk widget classes.

        References
        ----------
        [2] ttk themed widgets
        [5] ttk.Style.configure / map
        """
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure("TFrame",
            background=COLOURS["bg_dark"])

        style.configure("TLabelframe",
            background=COLOURS["bg_mid"],
            foreground=COLOURS["fg_accent"],
            bordercolor=COLOURS["separator"],
            relief="groove")
        style.configure("TLabelframe.Label",
            background=COLOURS["bg_mid"],
            foreground=COLOURS["fg_accent"],
            font=FONT_UI_BOLD)

        style.configure("TButton",
            background=COLOURS["bg_light"],
            foreground=COLOURS["fg_primary"],
            bordercolor=COLOURS["separator"],
            focuscolor=COLOURS["fg_accent"],
            font=FONT_UI)
        style.map("TButton",
            background=[("active", COLOURS["fg_accent"])],
            foreground=[("active", COLOURS["bg_dark"])])

        style.configure("TLabel",
            background=COLOURS["bg_dark"],
            foreground=COLOURS["fg_primary"],
            font=FONT_UI)

        style.configure("TCombobox", font=FONT_UI)

        style.configure("TSeparator",
            background=COLOURS["separator"])

        style.configure("TScrollbar",
            background=COLOURS["bg_mid"],
            troughcolor=COLOURS["bg_dark"],
            arrowcolor=COLOURS["fg_primary"])

        # Treeview (packet table) dark styling. Row height is derived from the
        # font's actual line height (plus a little padding) rather than a fixed
        # pixel value, so rows aren't clipped on HiDPI / fractional-scaling
        # displays where 9pt Courier is taller than 18px.
        import tkinter.font as tkfont
        _tree_font = tkfont.Font(family="Courier New", size=9)
        _row_height = _tree_font.metrics("linespace") + 6
        style.configure("Treeview",
            background=COLOURS["bg_dark"],
            foreground=COLOURS["fg_primary"],
            fieldbackground=COLOURS["bg_dark"],
            font=FONT_MONO,
            rowheight=_row_height)
        style.configure("Treeview.Heading",
            background=COLOURS["bg_mid"],
            foreground=COLOURS["fg_accent"],
            font=FONT_MONO_BOLD,
            relief="flat")
        style.map("Treeview",
            background=[("selected", COLOURS["fg_accent"])],
            foreground=[("selected", COLOURS["bg_dark"])])

        # Combobox: the field and its arrow must follow the dark theme, or it
        # renders as a bright light-grey box. The drop-down list is a separate
        # popdown Listbox styled via the option database.
        style.configure("TCombobox",
            fieldbackground=COLOURS["bg_light"],
            background=COLOURS["bg_light"],
            foreground=COLOURS["fg_primary"],
            arrowcolor=COLOURS["fg_primary"],
            bordercolor=COLOURS["separator"],
            selectbackground=COLOURS["bg_light"],
            selectforeground=COLOURS["fg_primary"])
        style.map("TCombobox",
            fieldbackground=[("readonly", COLOURS["bg_light"])],
            foreground=[("readonly", COLOURS["fg_primary"])],
            selectbackground=[("readonly", COLOURS["bg_light"])],
            selectforeground=[("readonly", COLOURS["fg_primary"])])
        self.root.option_add("*TCombobox*Listbox.background", COLOURS["bg_light"])
        self.root.option_add("*TCombobox*Listbox.foreground", COLOURS["fg_primary"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", COLOURS["fg_accent"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", COLOURS["bg_dark"])
        # Menus use the proportional UI face too (option_add wants a font
        # string, not a tuple).
        self.root.option_add("*Menu.font", "{%s} %d" % (FONT_UI[0], FONT_UI[1]))

    # ------------------------------------------------------------------
    # Menu bar
    # ------------------------------------------------------------------

    def _build_menu(self) -> None:
        """
        Construct and attach the application menu bar.

        File menu structure:
          Open…
          ────────────
          Print                  (Ctrl+P)
          Save As › CSV          (Ctrl+S)
          ────────────
          Close                  (Ctrl+W)
          ────────────
          Exit                   (Ctrl+Q)

        References
        ----------
        [3] tk.Menu – menubar construction:
            https://docs.python.org/3/library/tkinter.html#tkinter.Menu
        """
        menubar = tk.Menu(
            self.root,
            bg=COLOURS["menu_bg"],
            fg=COLOURS["menu_fg"],
            activebackground=COLOURS["fg_accent"],
            activeforeground=COLOURS["bg_dark"],
            relief="flat",
            bd=0,
        )

        # ── File menu ────────────────────────────────────────────────
        file_menu = tk.Menu(
            menubar,
            tearoff=0,
            bg=COLOURS["menu_bg"],
            fg=COLOURS["menu_fg"],
            activebackground=COLOURS["fg_accent"],
            activeforeground=COLOURS["bg_dark"],
        )

        file_menu.add_command(
            label="Open…",
            accelerator="Ctrl+O",
            command=self._menu_open,
        )
        file_menu.add_separator()

        file_menu.add_command(
            label="Print",
            accelerator="Ctrl+P",
            command=self._menu_print,
        )

        # Save As sub-menu (CSV is the only format at this stage;
        # additional formats – JSON, PDF – will be added in future modules)
        save_as_menu = tk.Menu(
            file_menu,
            tearoff=0,
            bg=COLOURS["menu_bg"],
            fg=COLOURS["menu_fg"],
            activebackground=COLOURS["fg_accent"],
            activeforeground=COLOURS["bg_dark"],
        )
        save_as_menu.add_command(
            label="CSV…",
            command=self._menu_save_csv,
        )
        file_menu.add_cascade(label="Save As", menu=save_as_menu)

        file_menu.add_separator()

        file_menu.add_command(
            label="Close",
            accelerator="Ctrl+W",
            command=self._menu_close,
        )
        file_menu.add_separator()

        file_menu.add_command(
            label="Exit",
            accelerator="Ctrl+Q",
            command=self._on_exit,
        )

        menubar.add_cascade(label="File", menu=file_menu)

        # ── Analyse menu ──────────────────────────────────────────────
        analyse_menu = tk.Menu(
            menubar,
            tearoff=0,
            bg=COLOURS["menu_bg"],
            fg=COLOURS["menu_fg"],
            activebackground=COLOURS["fg_accent"],
            activeforeground=COLOURS["bg_dark"],
        )
        analyse_menu.add_command(
            label="Network Map…",
            accelerator="Ctrl+M",
            command=self._menu_network_map,
        )
        analyse_menu.add_command(
            label="Asset Inventory…",
            accelerator="Ctrl+I",
            command=self._menu_asset_inventory,
        )
        menubar.add_cascade(label="Analyse", menu=analyse_menu)

        # ── Help menu (placeholder for future modules) ────────────────
        help_menu = tk.Menu(
            menubar,
            tearoff=0,
            bg=COLOURS["menu_bg"],
            fg=COLOURS["menu_fg"],
            activebackground=COLOURS["fg_accent"],
            activeforeground=COLOURS["bg_dark"],
        )
        help_menu.add_command(
            label="Show How-To",
            command=self._show_howto,
        )
        help_menu.add_separator()
        help_menu.add_command(
            label=f"About  {TOOL_NAME}  v{VERSION}",
            command=self._show_about,
        )
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.configure(menu=menubar)

        # ── Keyboard accelerators ────────────────────────────────────
        # bind_all so they work regardless of which widget has focus.
        self.root.bind_all("<Control-o>", lambda _e: self._menu_open())
        self.root.bind_all("<Control-p>", lambda _e: self._menu_print())
        self.root.bind_all("<Control-s>", lambda _e: self._menu_save_csv())
        self.root.bind_all("<Control-w>", lambda _e: self._menu_close())
        self.root.bind_all("<Control-m>", lambda _e: self._menu_network_map())
        self.root.bind_all("<Control-i>", lambda _e: self._menu_asset_inventory())
        self.root.bind_all("<Control-q>", lambda _e: self._on_exit())

    # ------------------------------------------------------------------
    # Menu action handlers
    # ------------------------------------------------------------------

    def _menu_open(self) -> None:
        """
        File › Open…  – delegate to FileLoaderFrame's browse action.

        The file dialog lives inside FileLoaderFrame._on_browse() so
        that the same dialog logic serves both the Browse button and
        the menu item without duplication.
        """
        # Trigger the browse action on the file loader panel
        self.file_loader_frame._on_browse()

    def _menu_print(self) -> None:
        """
        File › Print  – send packet listing to system printer.

        References
        ----------
        modules.file_loader.print_packet_listing()
        """
        self.file_loader_frame.print_listing()
        self.update_status("Print job submitted.")

    def _menu_save_csv(self) -> None:
        """
        File › Save As › CSV  – export packet listing to CSV file.

        References
        ----------
        modules.file_loader.export_rows_to_csv()
        """
        self.file_loader_frame.save_as_csv()
        self.update_status("CSV export complete.")

    def _menu_close(self) -> None:
        """
        File › Close  – clear the currently loaded file from the viewer.

        Does not close the application window.
        """
        self.file_loader_frame.close_file()
        self.update_status("File closed.")

    def _menu_network_map(self) -> None:
        """
        Analyse › Network Map…  – build a passive subnet → host → peer map
        from the IP conversations seen during the last load, and show it in
        a child window with DOT / JSON / CSV export.

        The conversation tally is gathered by the protocol engine during the
        same streaming pass as recognition, so opening the map costs nothing
        extra – it just reshapes data we already have.

        References
        ----------
        modules.network_map.NetworkMap / NetworkMapWindow
        """
        tally = self.file_loader_frame.conversation_tally()
        if not tally:
            messagebox.showinfo(
                "Network Map",
                "No IP conversations to map yet.\n\nOpen a PCAP file first.",
            parent=self.root)
            return
        try:
            from modules.network_map import NetworkMap, NetworkMapWindow
        except Exception as exc:                      # noqa: BLE001
            messagebox.showerror(
                "Network Map", f"Network map module unavailable:\n{exc}",
            parent=self.root)
            return
        NetworkMapWindow(self.root, NetworkMap.from_tally(tally))
        self.update_status("Network map opened.")

    def _menu_asset_inventory(self) -> None:
        """
        Analyse › Asset Inventory…  – build a passive asset inventory from the
        per-host facts gathered during the last load (roles, likely device
        types, services, Modbus identifiers, payload strings) and show it in a
        child window with CSV / JSON export.

        References
        ----------
        modules.asset_inventory.build_inventory / AssetInventoryWindow
        """
        hosts = self.file_loader_frame.host_inventory()
        if not hosts:
            messagebox.showinfo(
                "Asset Inventory",
                "No hosts to inventory yet.\n\nOpen a PCAP file first.",
            parent=self.root)
            return
        try:
            from modules.asset_inventory import build_inventory, AssetInventoryWindow
        except Exception as exc:                      # noqa: BLE001
            messagebox.showerror(
                "Asset Inventory", f"Asset inventory module unavailable:\n{exc}",
            parent=self.root)
            return
        AssetInventoryWindow(self.root, build_inventory(hosts))
        self.update_status("Asset inventory opened.")

    def _on_exit(self) -> None:
        """
        File › Exit / WM_DELETE_WINDOW  – confirm and quit.

        Uses messagebox.askokcancel so the user cannot accidentally
        close during a long packet-load operation.

        References
        ----------
        [7] tk.Tk.protocol WM_DELETE_WINDOW
        """
        if messagebox.askokcancel(
            "Exit",
            f"Exit {TOOL_NAME}?\n\nAny unsaved data will be lost.",
            parent=self.root):
            self.root.destroy()

    # ------------------------------------------------------------------
    # Help menu handlers
    # ------------------------------------------------------------------

    def _show_howto(self) -> None:
        """Help › Show How-To – expand the how-to section if collapsed."""
        self._howto_section.set_open(True)

    def _show_about(self) -> None:
        """Help › About – show a simple About dialog."""
        messagebox.showinfo(
            f"About {TOOL_NAME}",
            f"{TOOL_NAME}  –  Version {VERSION}\n\n"
            "PCAP-based Y2038 / Y2036 Epoch-Rollover Analysis\n"
            "for Operational Technology Networks.\n\n"
            "MSc Ethical Hacking and Cyber Security\n"
            "Research Thesis Tool\n\n"
            "Author: Ewan Robinson\n"
            "For academic use only.",
            parent=self.root)

    # ------------------------------------------------------------------
    # Layout builders
    # ------------------------------------------------------------------

    def _build_header(self) -> None:
        """
        Render the half-block "Y2038" wordmark in a slim tk.Text strip.

        The header is a single horizontal strip four text rows deep. The
        wordmark is drawn with Unicode half-block characters so vertical
        strokes are continuous (no gap between rows), with a tagline block
        (tool name, version, module purpose) to the right.

        References
        ----------
        Unicode block elements: https://www.unicode.org/charts/PDF/U2580.pdf
        """
        header = tk.Text(
            self.root,
            height=4,                     # four rows: the wordmark depth
            font=("Courier New", 9),      # narrow art fits comfortably at 9pt
            bg=COLOURS["bg_dark"],
            fg=COLOURS["fg_accent"],
            relief="flat",
            state="disabled",
            wrap="none",
            bd=0,
            padx=8,
            pady=2,
        )
        header.grid(row=0, column=0, sticky="ew", padx=0, pady=(2, 0))
        header.configure(state="normal")
        header.insert("1.0", _HEADER_ART)
        header.configure(state="disabled")

    def _build_howto_section(self) -> None:
        """
        How-To / Overview as a CollapsibleSection (row 1) - the same collapse
        mechanism every module uses, rather than a bespoke toggle button. Starts
        collapsed; the Help menu expands it.
        """
        self._howto_section = CollapsibleSection(
            self.root, "How-To / Overview", start_open=False,
        )
        self._howto_section.grid(row=1, column=0, sticky="ew", padx=10, pady=(4, 0))
        self._howto_section.body.columnconfigure(0, weight=1)
        self._howto_section.body.rowconfigure(0, weight=1)

        howto_text = tk.Text(
            self._howto_section.body,
            height=14,
            font=FONT_MONO,
            bg=COLOURS["bg_dark"],
            fg=COLOURS["fg_primary"],
            relief="flat",
            state="disabled",
            wrap="word",
            bd=0,
        )
        howto_scroll = ttk.Scrollbar(
            self._howto_section.body, orient="vertical", command=howto_text.yview
        )
        howto_text.configure(yscrollcommand=howto_scroll.set)
        howto_text.grid(row=0, column=0, sticky="nsew")
        howto_scroll.grid(row=0, column=1, sticky="ns")

        howto_text.configure(state="normal")
        howto_text.insert("1.0", HOWTO_TEXT)
        howto_text.configure(state="disabled")

    def _build_modules_area(self) -> None:
        """
        Scrollable container for the module sections (row 3, stretches).

        The module stack lives on a tk.Canvas with a single vertical scrollbar,
        so when every panel is open the window can be scrolled down to reach
        Module 01 at the bottom. Two things keep this from re-introducing the
        earlier problems:

          * The canvas window height is at least the viewport height, so when
            everything fits, Module 01 (row weight) still fills the space; it
            only overflows-and-scrolls once the open panels exceed the window.
          * The wheel handler defers to whichever Treeview / Text is under the
            pointer when that widget can still scroll, so scrolling over the
            packet list scrolls the list, not the outer canvas.

        The scrollbar auto-hides when the content already fits.
        """
        container = ttk.Frame(self.root)
        container.grid(row=3, column=0, sticky="nsew", padx=10, pady=6)
        container.rowconfigure(0, weight=1)
        container.columnconfigure(0, weight=1)
        self.root.rowconfigure(3, weight=1)

        self._canvas = tk.Canvas(
            container, bg=COLOURS["bg_dark"], highlightthickness=0,
        )
        self._vscroll = ttk.Scrollbar(
            container, orient="vertical", command=self._canvas.yview,
        )
        self._canvas.configure(yscrollcommand=self._vscroll.set)
        self._canvas.grid(row=0, column=0, sticky="nsew")
        self._vscroll.grid(row=0, column=1, sticky="ns")

        self._modules_frame = ttk.Frame(self._canvas)
        self._modules_frame.columnconfigure(0, weight=1)
        self._canvas_window = self._canvas.create_window(
            (0, 0), window=self._modules_frame, anchor="nw",
        )

        self._modules_frame.bind("<Configure>", self._on_modules_configure)
        self._canvas.bind("<Configure>", self._on_canvas_configure)
        # Wheel is bound globally so it works over any panel, but the handler
        # hands off to a scrollable Treeview/Text under the pointer first.
        self._canvas.bind_all("<MouseWheel>", self._on_mousewheel)
        self._canvas.bind_all("<Button-4>", self._on_mousewheel)
        self._canvas.bind_all("<Button-5>", self._on_mousewheel)

    def _sync_scrollregion(self) -> None:
        """Refresh the scrollregion and show/hide the scrollbar to match."""
        self._canvas.configure(scrollregion=self._canvas.bbox("all"))
        bbox = self._canvas.bbox("all")
        if not bbox:
            return
        content_h = bbox[3] - bbox[1]
        view_h = self._canvas.winfo_height()
        if content_h > view_h + 1:
            self._vscroll.grid()
        else:
            self._vscroll.grid_remove()

    def _on_modules_configure(self, _event: tk.Event) -> None:
        self._sync_scrollregion()

    def _on_canvas_configure(self, event: tk.Event) -> None:
        # Match the inner frame to the canvas width, and give it at least the
        # canvas height so Module 01 fills the space when everything fits.
        req_h = self._modules_frame.winfo_reqheight()
        self._canvas.itemconfig(
            self._canvas_window, width=event.width, height=max(req_h, event.height),
        )
        self._sync_scrollregion()

    def _scrollable_widget_under_pointer(self, event: tk.Event):
        """
        The Treeview/Text under the pointer that can still scroll, or None.
        Lets the wheel scroll the packet list instead of the outer canvas.
        """
        try:
            w = self.root.winfo_containing(event.x_root, event.y_root)
        except Exception:                              # noqa: BLE001
            return None
        while w is not None and w is not self._canvas:
            if w.winfo_class() in ("Treeview", "Text"):
                try:
                    first, last = w.yview()
                    if not (first <= 0.0 and last >= 1.0):
                        return w          # not fully shown -> it can scroll
                except Exception:          # noqa: BLE001
                    return None
                return None               # fully shown -> let the canvas scroll
            w = getattr(w, "master", None)
        return None

    def _on_mousewheel(self, event: tk.Event) -> None:
        if self._scrollable_widget_under_pointer(event) is not None:
            return                        # the inner widget handles it
        if getattr(event, "num", None) == 4:
            self._canvas.yview_scroll(-1, "units")
        elif getattr(event, "num", None) == 5:
            self._canvas.yview_scroll(1, "units")
        elif getattr(event, "delta", 0):
            self._canvas.yview_scroll(int(-event.delta / 120), "units")

    def _build_module_protocol_panel(self) -> None:
        """
        OT Protocol Recognition panel (Module 03), wrapped in a collapsible
        section so it can be folded away. The panel enumerates the registered
        dissectors, so it lists every recognisable protocol even before a file
        is loaded.
        """
        protocols = [
            {"name": d.NAME, "hint": d.HINT} for d in _DISSECTORS
        ]
        self._protocol_section = CollapsibleSection(
            self._modules_frame,
            "Module 03  \u00b7  OT Protocol Recognition (passive, scored)",
        )
        self._protocol_section.grid(row=0, column=0, sticky="ew", padx=6, pady=(6, 0))
        self._modules_frame.rowconfigure(0, weight=0)

        self.protocol_panel = ProtocolPanel(
            self._protocol_section.body, protocols=protocols, padding=6,
        )
        self.protocol_panel.grid(row=0, column=0, sticky="ew")
        self._protocol_section.body.columnconfigure(0, weight=1)

    def _build_module_time_panel(self) -> None:
        """
        Time-Field Analysis panel (Module 05), in its own collapsible section,
        below the protocol panel and above the packet rows. Wired to the file
        loader so it updates once a load (and its analysis) completes.
        """
        self._time_section = CollapsibleSection(
            self._modules_frame,
            "Module 05  \u00b7  Time-Field Analysis (Y2036 / Y2038 exposure)",
        )
        self._time_section.grid(row=1, column=0, sticky="ew", padx=6, pady=(6, 0))
        self._modules_frame.rowconfigure(1, weight=0)

        self.time_panel = TimeAnalysisPanel(self._time_section.body, padding=6)
        self.time_panel.grid(row=0, column=0, sticky="ew")
        self._time_section.body.columnconfigure(0, weight=1)

    def _build_module_file_loader(self) -> None:
        """
        Capture loader and packet viewer (Module 01), in a collapsible section
        that is allowed to stretch so the packet list keeps most of the room.

        Callbacks are wired here: protocol_callback -> the Module 03 panel,
        time_analysis_callback -> the Module 05 panel, plus the analysing
        spinner toggle and the sample-percentage getter.
        """
        self._loader_section = CollapsibleSection(
            self._modules_frame,
            "Module 01  \u00b7  PCAP Loader & Packet Viewer",
        )
        self._loader_section.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        self._modules_frame.rowconfigure(2, weight=1)     # this section expands

        self.file_loader_frame = FileLoaderFrame(
            self._loader_section.body, padding=10,
        )
        self.file_loader_frame.grid(row=0, column=0, sticky="nsew")
        self._loader_section.body.rowconfigure(0, weight=1)
        self._loader_section.body.columnconfigure(0, weight=1)

        # Wire passive protocol recognition -> panel.
        self.file_loader_frame.protocol_callback = (
            self.protocol_panel.update_from_summary
        )
        # Wire Module 05 time-field analysis -> panel.
        self.file_loader_frame.time_analysis_callback = (
            self.time_panel.update_from_results
        )
        # Wire the analysis "in progress" spinner toggle -> panel.
        self.file_loader_frame.time_analysing_callback = (
            self.time_panel.set_analysing
        )
        # Let the loader read the chosen time-analysis sample percentage.
        self.file_loader_frame.sample_percent_getter = (
            self.time_panel.get_sample_percent
        )

    def _build_status_bar(self) -> None:
        """Build a slim status bar at the bottom of the root window (row 4)."""
        bar = tk.Frame(self.root, bg=COLOURS["bg_mid"], height=22)
        bar.grid(row=4, column=0, sticky="ew")
        bar.columnconfigure(1, weight=1)

        tk.Label(
            bar,
            text=f"  {TOOL_NAME}  v{VERSION}",
            bg=COLOURS["bg_mid"],
            fg=COLOURS["fg_amber"],
            font=FONT_UI_SMALL,
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=4)

        self._status_msg = tk.StringVar(value="Ready.")
        tk.Label(
            bar,
            textvariable=self._status_msg,
            bg=COLOURS["bg_mid"],
            fg=COLOURS["fg_dim"],
            font=FONT_UI_SMALL,
            anchor="center",
        ).grid(row=0, column=1, sticky="ew")

        tk.Label(
            bar,
            text="For academic use only.  ",
            bg=COLOURS["bg_mid"],
            fg=COLOURS["fg_dim"],
            font=FONT_UI_SMALL,
            anchor="e",
        ).grid(row=0, column=2, sticky="e")

    # ------------------------------------------------------------------
    # Public helpers
    # ------------------------------------------------------------------

    def update_status(self, message: str) -> None:
        """
        Update the status bar centre label.

        Parameters
        ----------
        message : str
            Short status string (≤ 60 chars recommended).
        """
        self._status_msg.set(message)
        self.root.update_idletasks()

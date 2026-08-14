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
y2038_inspector.py
==================
Y2038 Inspector - Main Entry Point
MSc Ethical Hacking and Cyber Security - Research Thesis Tool
Line up neatly!

Description:
    Modular, PASSIVE PCAP analysis framework for detecting Y2038 epoch
    overflow exposure in Operational Technology (OT) network traffic.

    "Passive" means the tool only ever READS capture files. It never
    transmits, injects, replays, or otherwise emits any traffic onto a
    network. All analysis is static and offline.

    This is the main launcher module. It owns the canonical VERSION
    constant, the compact ASCII-art header, the banner and how-to text,
    and dispatches to either the GUI or CLI interface at runtime.

Author:      Ewan Robinson
Institution: MSc Ethical Hacking and Cyber Security
Version:     See VERSION constant below

References:
    [1] Python argparse documentation:
        https://docs.python.org/3/library/argparse.html
    [2] Python tkinter documentation:
        https://docs.python.org/3/library/tkinter.html
    [3] PEP 8 - Style Guide for Python Code:
        https://peps.python.org/pep-0008/
    [4] Y2038 problem overview (GNU C Library):
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html
    [5] Scapy PCAP handling documentation:
        https://scapy.readthedocs.io/en/latest/usage.html#reading-pcap-files
    [6] Unicode block elements (U+2580-U+259F):
        https://www.unicode.org/charts/PDF/U2580.pdf

License:
    For academic use only. Not for commercial deployment.
"""

import sys
import argparse

# ---------------------------------------------------------------------------
# GLOBAL CONSTANTS
# Centralised here so every module can import from y2038_inspector.py
# and remain consistent across the entire application.
# ---------------------------------------------------------------------------

VERSION   = "0.12.8"          # Semantic version: MAJOR.MINOR.PATCH
AUTHOR    = "Ewan Robinson"
TOOL_NAME = "Y2038 Inspector"


# ---------------------------------------------------------------------------
# ASCII ARTWORK  -  half-block "Y2038" wordmark (no vertical gaps)
#
# The header logo is a single horizontal strip, four text rows deep. The
# "Y2038" wordmark is defined as a pixel matrix and rendered two pixel-rows
# per text-row using Unicode half-block characters (▀ ▄ █), so vertical
# strokes are continuous with no whitespace between rows. A small tagline
# block (tool name, version, module purpose) sits to the right.
#
# Building it here (rather than hard-coding the rendered text) keeps VERSION
# the single source of truth.
#
# Reference: Unicode block elements U+2580-U+259F
# ---------------------------------------------------------------------------

# Pixel matrices for the characters in "Y2038": 7 pixel-rows tall, 5 wide,
# '#' = lit pixel, ' ' = unlit. These are rendered two pixel-rows per text
# row using Unicode half-block characters (▀ ▄ █) so vertical strokes are
# continuous with NO whitespace gap between rows.
_GLYPHS = {
    "Y": ["#   #", "#   #", " # # ", "  #  ", "  #  ", "  #  ", "  #  "],
    "2": ["#####", "#   #", "    #", " ### ", "#    ", "#    ", "#####"],
    "0": [" ### ", "#   #", "#   #", "#   #", "#   #", "#   #", " ### "],
    "3": ["#####", "    #", "    #", " ### ", "    #", "    #", "#####"],
    "8": [" ### ", "#   #", "#   #", " ### ", "#   #", "#   #", " ### "],
}


def _assemble_pixels(word: str, gap: int = 1) -> list:
    """Lay the pixel matrices of `word` side by side, separated by `gap` px."""
    rows = len(next(iter(_GLYPHS.values())))
    sep = " " * gap
    return [sep.join(_GLYPHS[ch][r] for ch in word) for r in range(rows)]


def _halfblock(pixel_rows: list) -> list:
    """
    Collapse a pixel matrix to text rows using half-block characters.

    Two pixel-rows map to one text-row: both lit -> '█', top only -> '▀',
    bottom only -> '▄', neither -> ' '. This removes the vertical gap that
    appears when stacking full blocks.
    """
    width = max(len(r) for r in pixel_rows)
    grid  = [r.ljust(width) for r in pixel_rows]
    out   = []
    for r in range(0, len(grid), 2):
        top = grid[r]
        bot = grid[r + 1] if r + 1 < len(grid) else " " * width
        line = []
        for c in range(width):
            t, b = top[c] == "#", bot[c] == "#"
            line.append("█" if t and b else "▀" if t else "▄" if b else " ")
        out.append("".join(line))
    return out


def _build_ascii_art(version: str) -> str:
    """
    Assemble the half-block "Y2038" wordmark + tagline as one string.

    Parameters
    ----------
    version : str
        The VERSION constant, interpolated into the tagline.

    Returns
    -------
    str
        A four-line string: the half-block wordmark on the left with a
        right-hand tagline block (tool name, version, module purpose).
        Suitable for a height=4 tk.Text strip or stdout in CLI mode.
    """
    logo_rows = _halfblock(_assemble_pixels("Y2038"))
    tagline = [
        f"Y2038 INSPECTOR        v{version}",
        "─" * 29,
        "Passive OT-PCAP Epoch-Overflow",
        "Protocol Recognition Dissector",
    ]
    rows = max(len(logo_rows), len(tagline))
    out = []
    for i in range(rows):
        left  = logo_rows[i] if i < len(logo_rows) else " " * len(logo_rows[0])
        right = tagline[i]  if i < len(tagline)  else ""
        out.append(f"{left}    {right}")
    return "\n".join(out)


ASCII_ART = _build_ascii_art(VERSION)

# Short single-line banner for CLI headings and status bar
BANNER = (
    f"  {TOOL_NAME} v{VERSION}  |  "
    "Passive PCAP-based Y2038 Epoch Overflow Analysis for OT Networks"
)

SEPARATOR = "=" * 78   # Consistent visual divider for CLI output


# ---------------------------------------------------------------------------
# HOW-TO TEXT
# Displayed on application launch (splash panel in GUI, stdout in CLI).
# ---------------------------------------------------------------------------

HOWTO_TEXT = f"""
{TOOL_NAME}  -  Version {VERSION}
{"─" * 60}
OVERVIEW
  Y2038 Inspector reads captured network traffic (PCAP / PCAPNG) and
  looks, passively, for time fields whose fixed width leaves them
  exposed to an epoch rollover. It never sends a packet - it only
  reads capture files.

  Two rollover dates are in scope:
      Y2038 - signed 32-bit Unix seconds overflow on 2038-01-19
              03:14:07 UTC (0x7FFFFFFF). The main target.
      Y2036 - NTP's 32-bit seconds-since-1900 field wraps on
              2036-02-07 06:28:16 UTC. Same class of bug, two years
              earlier; flagged in its own right.

WORKING WITH THE PANELS
  Each module is a collapsible section - click the >/v bar to fold it
  away and keep the window tidy (the same way How-To folds).

  [01] PCAP Loader & Packet Viewer
        Open a file, then browse a one-line-per-packet table.
        DOUBLE-CLICK any packet to open its detail window: the layer/
        field tree, a raw hex dump, and - the useful part - a
        "Time-field proof" pane that SHADES the exact bytes the
        analysis used and explains each one in plain language
        (e.g. which Modbus registers hold the clock, or the NTP
        timestamp that wraps in 2036). This is where the specifics
        live.
  [03] OT Protocol Recognition
        Passive, scored recognition of the OT protocols in the
        capture: Modbus/TCP, PROFINET/IP, S7comm, DNP3/TCP,
        BACnet/IP, NTP, and a TCP/IP fallback for anything else.
        Weak or brief matches are still reported as SUSPECTED so
        nothing is silently dropped. If only two protocols show up,
        the panel notes that one is most likely carried on / derived
        from the other rather than being a separate stack.
  [04] Network Map      Subnet -> host -> peer view, with a graph.
  [05] Time-Field Analysis
        One row per analysable protocol: how it carries time, how
        wide the field is, and the rollover verdict (Y2038
        VULNERABLE / potential, Y2036 ROLLOVER, not vulnerable, or
        unknown). Rows shown in RED are low-confidence - the protocol
        was only suspected, so read them with caution. DOUBLE-CLICK a
        row for the general reasoning; it points you at Module 01 for
        the exact proving bytes.
  [06] Asset Inventory  Passive device/role/type inference per host.

READING THE RESULTS
  - A coloured verdict (red = Y2038 vulnerable, orange = Y2036, amber
    = potential) means a fixed-width time field is in play - open the
    reasoning, then double-click a packet to see the bytes.
  - RED rows in Module 05 are low-confidence (suspected protocol),
    not necessarily "vulnerable" - the colour flags reliability.
  - "unknown" is not "safe": it means the representation could not be
    pinned down from this capture. Widen the sample % or capture the
    device's time reads and re-run.

MENU  (File / Analyse / Help)
  Open, Save As > CSV, Print, Close, Exit; Network Map, Asset
  Inventory; Show How-To and About.

USAGE
  GUI:  python y2038_inspector.py
  CLI:  python y2038_inspector.py --cli [--file <path_to_pcap>]
  Help: python y2038_inspector.py --help

LOGGING
  A rotating log (y2038_inspector.log, ~1 MB) records the run at INFO
  level - handy if a load or analysis doesn't do what you expect. Set
  the Y2038_LOG environment variable to move it.

NOTES
  - All analysis is local; nothing is transmitted.
  - For OT/ICS network security research.
  - Requires Scapy >= 2.5.0 and Python >= 3.9.
{"─" * 60}
"""


# ---------------------------------------------------------------------------
# ARGUMENT PARSER
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    """
    Construct and return the CLI argument parser.

    Returns
    -------
    argparse.ArgumentParser

    References
    ----------
    [1] https://docs.python.org/3/library/argparse.html
    """
    parser = argparse.ArgumentParser(
        prog="y2038_inspector",
        description=(
            f"{TOOL_NAME} v{VERSION} - "
            "Passive static PCAP analysis for Y2038 epoch overflow exposure."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python y2038_inspector.py                     # launch GUI\n"
            "  python y2038_inspector.py --cli               # launch CLI\n"
            "  python y2038_inspector.py --cli --file a.pcap # CLI + file\n"
        ),
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Run in command-line interface mode (no GUI).",
    )
    parser.add_argument(
        "--file",
        metavar="PATH",
        type=str,
        default=None,
        help="Path to a .pcap or .pcapng file (CLI mode).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser


# ---------------------------------------------------------------------------
# CLI ENTRY POINT
# ---------------------------------------------------------------------------

def run_cli(file_path: str | None = None) -> None:
    """
    Launch Y2038 Inspector in CLI mode.

    Parameters
    ----------
    file_path : str | None
        Optional path supplied via --file.
    """
    print(ASCII_ART)
    print(SEPARATOR)
    print(BANNER)
    print(SEPARATOR)
    print(HOWTO_TEXT)

    if file_path:
        # Module 01 - load + per-packet listing 
        # Use the NOQA to stop errors on load and parse if its free loading
        from modules.file_loader import load_pcap_cli         # noqa: PLC0415
        load_pcap_cli(file_path)

        # Module 03 - passive protocol recognition report
        from modules.protocol_dissector import scan_file_cli  # noqa: PLC0415
        scan_file_cli(file_path)
    else:
        print("  No file specified.  Use --file <path> or run without --cli")
        print("  to open the GUI file browser.\n")


# ---------------------------------------------------------------------------
# GUI ENTRY POINT
# ---------------------------------------------------------------------------

def run_gui() -> None:
    """
    Launch Y2038 Inspector in GUI mode.

    tkinter is checked on its own first, so a genuine tkinter problem is
    reported as one. A failure importing the application modules is a
    different problem and is reported with the actual missing module name
    rather than being blamed on tkinter.

    References
    ----------
    [2] https://docs.python.org/3/library/tkinter.html
    """
    # 1) tkinter itself.
    try:
        import tkinter as tk                             # noqa: PLC0415
    except ImportError as exc:
        print(
            f"[ERROR] tkinter is not available: {exc}\n"
            "        Install it (e.g. 'sudo apt install python3-tk') "
            "or run with --cli.\n"
        )
        sys.exit(1)

    # 2) The application modules. If this fails it is NOT a tkinter issue.
    try:
        from modules.gui_main import Y2038InspectorApp   # noqa: PLC0415
    except ImportError as exc:
        missing = getattr(exc, "name", None) or "(unknown)"
        print(
            f"[ERROR] Could not import the application modules: {exc}\n"
            f"        Missing module: {missing}\n"
            "        Check the file layout is intact (the 'modules/' folder\n"
            "        and the 'modules/time_analysis/' sub-folder, with its\n"
            "        base.py), and clear any stale byte-cache, e.g.:\n"
            "          find . -name __pycache__ -type d -exec rm -rf {} +\n"
        )
        sys.exit(1)

    # 3) Run. Keep mainloop outside the import guards so a runtime error
    #    here isn't mis-reported as an import failure.
    root = tk.Tk()
    app  = Y2038InspectorApp(root)   # noqa: F841
    root.mainloop()


# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------

def main() -> None:
    """Parse runtime arguments and dispatch to GUI or CLI mode."""
    parser = build_arg_parser()
    args   = parser.parse_args()

    # Set up logging before anything else, so the whole run is traceable.
    try:
        from modules.logsetup import configure_logging, get_logger  # noqa: PLC0415
        configure_logging()
        get_logger(__name__).info(
            "%s v%s starting (%s mode)",
            TOOL_NAME, VERSION, "CLI" if args.cli else "GUI")
    except Exception:                                # noqa: BLE001
        pass    # logging must never stop the tool from running

    if args.cli:
        run_cli(file_path=args.file)
    else:
        run_gui()


if __name__ == "__main__":
    main()

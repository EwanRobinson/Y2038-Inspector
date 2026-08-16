# Y2038 Inspector — passive PCAP analysis for OT Y2038/Y2036 epoch-overflow exposure.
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
modules/theme.py
================
The single source of truth for the dark-terminal palette and the two font
families the interface uses. Both gui_main.py and file_loader.py import from
here, so a theme change happens in one place instead of a find-and-replace
across files.

FONT_MONO is kept for the things that genuinely need fixed pitch - the packet
table, the hex dump, the ASCII header and the aligned reasoning text. FONT_UI
carries the chrome (menus, headings, labels, status bar) so there's an actual
typographic hierarchy rather than one monospace face at three sizes.
"""

# Dark-terminal palette (GitHub-dark-ish). Keys are referenced by name so the
# meaning travels with the value.
COLOURS = {
    "bg_dark":    "#0d1117",
    "bg_mid":     "#161b22",
    "bg_light":   "#21262d",
    "fg_primary": "#c9d1d9",
    "fg_accent":  "#00CC66",
    "fg_amber":   "#f0a500",
    "fg_dim":     "#484f58",
    "separator":  "#30363d",
    "menu_bg":    "#1c2128",
    "menu_fg":    "#c9d1d9",
}

# Proportional face for chrome; DejaVu Sans is the Ubuntu default and Tk falls
# back to its own default if it isn't present, so this is safe cross-platform.
FONT_UI        = ("DejaVu Sans", 10)
FONT_UI_SMALL  = ("DejaVu Sans", 9)
FONT_UI_BOLD   = ("DejaVu Sans", 10, "bold")
FONT_UI_TITLE  = ("DejaVu Sans", 11, "bold")

# Fixed pitch for data / art / aligned text.
FONT_MONO       = ("Courier New", 9)
FONT_MONO_BOLD  = ("Courier New", 9, "bold")

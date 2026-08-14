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
modules/time_analysis/base.py
=============================
Y2038 Inspector - Module 05: Time-Field Analysis (shared base)

The whole point of this tool is to work out whether an OT protocol's time
handling is exposed to the 2038 problem. That problem is specific: it contains
a value that counts *seconds since 1970-01-01* in a *signed 32-bit* integer,
which rolls over at 03:14:07 UTC on 19 January 2038.

The trap we can fall into is assuming every timestamp is that. Most OT
protocols are not:

  * DNP3 carries a 48-bit millisecond count - far too wide to overflow in
    2038 (it lasts into the year ~10000).
  * BACnet uses a structured Date+Time (separate year/month/day fields), not
    a seconds counter at all.
  * S7comm uses BCD DATE_AND_TIME or the 12-byte DTL struct, or a 64-bit
    nanosecond LDT - none of them a 32-bit seconds field.
  * PROFINET's time comes from PTP/IEEE-1588: 48-bit seconds + 32-bit ns.
  * Modbus has no native time type at all - vendors stuff an epoch into
    16-bit registers, and *that* is where a real 32-bit-seconds value
    (split across two registers) can hide. This is the one to watch.

So each protocol gets its own analyser module (called only once Module 03
has decided which protocol a flow is). Each returns a TimeAnalysis: what the
time representation is, how wide it is, whether it's split across registers,
and - with full reasoning - whether that adds up to Y2038 exposure.

The "easy way to decide 32 vs 64", referenced throughout: take the candidate
field and interpret it as seconds (or ms) since 1970. If it decodes to a
sane present-day date at 32 bits, it's a 32-bit epoch (and 2038-exposed). If
you only get a sane date by reading 48 or 64 bits, it's wider and safe. The
width at which the number becomes "now-ish" is the answer. That test lives in
plausible_unix_seconds()/plausible_unix_millis() below.

References:
    [1] Year 2038 problem (signed 32-bit time_t):
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html
    [2] Python datetime (UTC decoding for the plausibility check):
        https://docs.python.org/3/library/datetime.html
    [3] Python dataclasses:
        https://docs.python.org/3/library/dataclasses.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (base)
Version: imported from y2038_inspector.VERSION
"""

import datetime
from dataclasses import dataclass, field
from typing import List, Optional

try:
    from y2038_inspector import VERSION
except ModuleNotFoundError:
    VERSION = "0.12.8"


# ---------------------------------------------------------------------------
# Verdicts - What do we think the state is?
# ---------------------------------------------------------------------------

VULNERABLE     = "vulnerable"       # a 32-bit signed seconds-since-1970 field
POTENTIAL      = "potential"        # could be 32-bit epoch (e.g. vendor regs)
ROLLOVER_2036  = "rollover-2036"    # a 32-bit time field that wraps in 2036
                                    # (e.g. NTP seconds-since-1900) - same class
                                    # of fixed-width rollover bug as Y2038, two
                                    # years earlier; must be checked likewise.
NOT_VULNERABLE = "not-vulnerable"   # wider field, ms count, or structured
UNKNOWN        = "unknown"          # not enough evidence to say

VERDICT_ORDER = {VULNERABLE: 0, ROLLOVER_2036: 1, POTENTIAL: 2,
                 UNKNOWN: 3, NOT_VULNERABLE: 4}


# ---------------------------------------------------------------------------
# Plausibility windows - "does this number look like a timestamp for *now*?"
# Deliberately generous: it runs from mid-2017 to ~2046 so that a value close
# to (or just past) the 2038 boundary still reads as plausible. Ref [1].
# ---------------------------------------------------------------------------

_SEC_MIN = 1_500_000_000          # 2017-07-14 UTC
_SEC_MAX = 2_400_000_000          # 2046-01-xx UTC  (deliberately beyond 2038)
_MS_MIN  = _SEC_MIN * 1_000
_MS_MAX  = _SEC_MAX * 1_000
_2038    = 2_147_483_647          # 0x7FFFFFFF - signed 32-bit seconds rollover


def plausible_unix_seconds(value: int) -> bool:
    """True if ``value`` reads as a present-day Unix *seconds* timestamp."""
    return _SEC_MIN <= value <= _SEC_MAX


def plausible_unix_millis(value: int) -> bool:
    """True if ``value`` reads as a present-day Unix *milliseconds* timestamp."""
    return _MS_MIN <= value <= _MS_MAX


def decode_unix(value: int, unit: str = "seconds") -> Optional[str]:
    """
    Render a Unix value as an ISO UTC string, or None if it's out of range.

    Only used to put a human-readable date next to the evidence. Ref [2].
    """
    try:
        secs = value / 1000.0 if unit == "milliseconds" else float(value)
        return datetime.datetime.fromtimestamp(
            secs, tz=datetime.timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError):
        return None


def crosses_2038(value_seconds: int) -> bool:
    """True if a seconds value is at or beyond the signed-32 rollover."""
    return value_seconds >= _2038


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class TimeAnalysis:
    """
    The outcome of analysing one protocol's time handling.

    Attributes
    ----------
    protocol : str
        Protocol name (matches the Module 03 dissector NAME).
    representation : str
        Plain description of how time is carried, e.g.
        "48-bit milliseconds since 1970-01-01 UTC".
    bit_width : int | None
        Effective width of the time value in bits, or None if the
        representation is structured (separate calendar fields).
    split : str
        How the value is laid out: "single", "split-2x16", "split-4x16",
        "split-2x32", "structured", or "none".
    epoch : str
        The epoch / reference, e.g. "1970-01-01 UTC" or
        "calendar (year stored as year-1900)" or "n/a".
    unit : str
        "seconds", "milliseconds", "nanoseconds", "BCD", "structured".
    verdict : str
        One of VULNERABLE / POTENTIAL / NOT_VULNERABLE / UNKNOWN.
    confidence : float
        0.0-1.0 - higher when packet evidence backed up the documented
        profile rather than the profile alone.
    reasoning : list[str]
        Ordered, human-readable explanation of how the verdict was reached.
    evidence : list[str]
        Notes on anything actually observed in the sampled packets.
    """
    protocol:       str
    representation: str
    bit_width:      Optional[int]
    split:          str
    epoch:          str
    unit:           str
    verdict:        str
    confidence:     float = 0.5
    reasoning:      List[str] = field(default_factory=list)
    evidence:       List[str] = field(default_factory=list)
    # True when the protocol behind this result was only *suspected* (low
    # recognition score / few packets), so the finding is worth showing but
    # should be read with caution. The GUI renders these rows in red.
    low_confidence: bool = False
    # Byte locations of the time field(s) this verdict rests on, for the
    # embedded/deep-scan case where they can't be found structurally. Each is
    # {offset, width, endian, unit}. Lets Module 01 colour and highlight the
    # exact rows/bytes that carry the evidence.
    field_locations: List[dict] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Base analyser
# ---------------------------------------------------------------------------

class TimeFieldAnalyser:
    """
    Base class for a per-protocol time-field analyser.

    Subclasses set PROTOCOL and implement analyse(samples), where samples is
    a list of application-layer payloads (bytes) captured for that protocol
    during the scan. analyse() must never raise - on any trouble it should
    fall back to the documented profile with a lowered confidence.
    """

    PROTOCOL: str = "Unknown"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:   # pragma: no cover
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Register/word helpers (used mainly by the Modbus analyser, but generic)
# ---------------------------------------------------------------------------

def words_to_value(words: List[int], word_bits: int = 16,
                   big_word_first: bool = True) -> int:
    """
    Combine a list of fixed-width words (MSW first by default) into one int.

    This is the mechanics behind "is the time split across registers?": give
    it two 16-bit registers and you get the 32-bit value they form; give it
    four and you get the 64-bit value. The caller then asks whether that
    number is a plausible timestamp at that width.
    """
    value = 0
    seq = words if big_word_first else list(reversed(words))
    for w in seq:
        value = (value << word_bits) | (w & ((1 << word_bits) - 1))
    return value

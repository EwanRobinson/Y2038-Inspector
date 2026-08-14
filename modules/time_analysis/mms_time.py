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
modules/time_analysis/mms_time.py
=================================
Y2038 Inspector - Module 05: Time-Field Analysis for MMS / IEC 61850.

MMS (ISO 9506), as mapped by IEC 61850-8-1, is the substation/ship-automation
protocol that shares TCP/102 with Siemens S7comm. Unlike S7, its main time
type is squarely in scope:

  UtcTime  - 8 octets:
      * SecondSinceEpoch : 32-bit count of seconds since 1970-01-01 UTC
      * FractionOfSecond : 24 bits
      * TimeQuality      : 8 bits (leap/clock flags + accuracy)

That 32-bit seconds-since-1970 field is the same shape as a Unix time_t. The
standard defines it as UNSIGNED (so it would wrap in 2106), but a great many
implementations store and compare it in a SIGNED 32-bit int - which overflows
on 2038-01-19, exactly the Y2038 hazard. Either way it's a fixed 32-bit
seconds field and belongs on the audit list.

Other IEC 61850 time types are not 2038-exposed: BinaryTime / TimeOfDay uses
milliseconds-since-midnight plus a 16-bit days-since-1984-01-01 count.

We can't fully BER-decode MMS from a passive sample easily, so the verdict
here documents the UtcTime characteristics and leans on the cross-packet deep
scan (wired in by the dispatcher) to locate the actual 32-bit
SecondSinceEpoch field and raise the verdict to POTENTIAL when it's present.

References:
    [1] ISO 9506 - Manufacturing Message Specification.
    [2] IEC 61850-8-1 - MMS mapping; UtcTime (SecondSinceEpoch):
        https://webstore.iec.ch/publication/6021
    [3] Year 2038 problem:
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (MMS / IEC 61850)
Version: imported from y2038_inspector.VERSION
"""

from typing import List

from .base import TimeAnalysis, TimeFieldAnalyser, UNKNOWN


class MmsIec61850TimeAnalyser(TimeFieldAnalyser):
    """Document IEC 61850 UtcTime; the deep scan locates the actual field."""

    PROTOCOL = "MMS/IEC61850"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        n = len([s for s in samples if s])
        reasoning = [
            "MMS / IEC 61850-8-1 shares TCP/102 with S7comm but is a different "
            "protocol (OSI session/presentation/ACSE then a BER-encoded MMS "
            "PDU, not the S7 0x32 header).",
            "Its time type of concern is UtcTime: a 32-bit SecondSinceEpoch "
            "(seconds since 1970) plus a 24-bit fraction and an 8-bit quality "
            "byte. The standard defines the seconds as UNSIGNED (wrapping in "
            "2106), but implementations that hold it in a SIGNED 32-bit int "
            "overflow on 2038-01-19 - the Y2038 hazard. Either way it is a "
            "fixed 32-bit seconds field and is treated as in scope.",
            "The other IEC 61850 time type, BinaryTime/TimeOfDay, uses "
            "milliseconds-since-midnight with a 16-bit days-since-1984 count, "
            "which is not 2038-exposed.",
            "No fixed application-layer offset is decoded here directly; the "
            "cross-packet deep scan runs on these payloads and, if it finds "
            "the 32-bit SecondSinceEpoch decoding into a plausible date, raises "
            "this to POTENTIAL with the offset and value.",
        ]
        evidence = [
            f"Scanned {n} MMS/IEC 61850 payload(s) for a UtcTime "
            "SecondSinceEpoch; see any 'deep scan' note below for a hit."
        ]
        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation=("IEC 61850 UtcTime - 32-bit SecondSinceEpoch "
                            "(seconds since 1970) + fraction + quality"),
            bit_width=32, split="utctime-32", epoch="1970-01-01 UTC",
            unit="seconds", verdict=UNKNOWN, confidence=0.45,
            reasoning=reasoning, evidence=evidence,
        )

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
modules/time_analysis/bacnet_time.py
====================================
Y2038 Inspector - Module 05: Time-Field Analysis for BACnet/IP

BACnet (ANSI/ASHRAE 135) doesn't count seconds at all. Its two primitive
time types are field-structured:

  * Date - 4 octets: (year - 1900), month, day, day-of-week.
  * Time - 4 octets: hour, minute, second, hundredths.

A "DateTime" is just those two together (8 octets). Because the year is its
own octet (stored as year minus 1900), there is no 32-bit seconds value to
overflow, so the 2038 problem doesn't really apply. BACnet's own calendar limit 
is elsewhere: the year octet runs 0-254 (so up to 2154), with 255 meaning
"unspecified".

We add a light look for the BACnet application tags for Date (tag 10) and
Time (tag 11) in the sampled APDUs as corroboration; the verdict itself comes
from the standard.

References:
    [1] BACnet / ANSI-ASHRAE 135 - Date and Time primitive types:
        http://www.bacnet.org/
    [2] Year 2038 problem:
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (BACnet)
Version: imported from y2038_inspector.VERSION
"""

from typing import List

from .base import TimeAnalysis, TimeFieldAnalyser, NOT_VULNERABLE


class BACnetTimeAnalyser(TimeFieldAnalyser):
    """BACnet time is structured calendar fields - no seconds counter."""

    PROTOCOL = "BACnet/IP"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        reasoning = [
            "BACnet (ASHRAE 135) represents time as structured fields, not a "
            "seconds count:",
            "• Date = 4 octets: (year - 1900), month, day, day-of-week.",
            "• Time = 4 octets: hour, minute, second, hundredths.",
            "Because the year is its own octet, there is no 32-bit "
            "seconds-since-1970 value anywhere, so the 2038 rollover cannot "
            "occur. Verdict: not exposed.",
            "(For completeness, BACnet's own calendar ceiling is the year "
            "octet: 0-254 maps to 1900-2154, with 255 = unspecified - a "
            "different, far-off concern.)",
        ]
        evidence: list = []

        # Application tags: Date = tag number 10 -> 0xA4 (tag 10, length 4),
        # Time = tag number 11 -> 0xB4. Light scan only.
        date_t = time_t = 0
        try:
            for payload in samples:
                date_t += payload.count(0xA4)
                time_t += payload.count(0xB4)
        except Exception:                          # noqa: BLE001
            pass
        if date_t or time_t:
            evidence.append(
                f"Application-tag bytes for Date (0xA4 x{date_t}) and Time "
                f"(0xB4 x{time_t}) seen in the sample, consistent with the "
                "structured Date/Time encoding."
            )
        else:
            evidence.append("No Date/Time application tags spotted in the "
                            "sample; verdict rests on the BACnet standard.")

        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation="Structured Date (4 octets) + Time (4 octets); "
                           "year stored as (year - 1900)",
            bit_width=None,
            split="structured",
            epoch="calendar (year stored as year - 1900)",
            unit="structured calendar",
            verdict=NOT_VULNERABLE,
            confidence=0.8 if (date_t or time_t) else 0.7,
            reasoning=reasoning,
            evidence=evidence,
        )

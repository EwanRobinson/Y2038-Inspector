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
modules/time_analysis/s7comm_time.py
====================================
Y2038 Inspector - Module 05: Time-Field Analysis for S7comm

Siemens S7 absolute-time types are all structured or wider than 32 bits, so
none of them is subject to the classic 2038 hazard:

  * DATE_AND_TIME (DT) - 8 bytes of BCD: year (2-digit), month, day, hour,
    minute, second, two-digit milliseconds, weekday. It's a packed calendar,
    not a seconds counter. Its own limitation is the BCD two-digit year
    (typically windowed to 1990-2089), nothing to do with 2038.
  * DTL - a 12-byte struct: 16-bit year, then month/day/weekday/hour/minute/
    second bytes, then 32-bit nanoseconds. Again calendar fields, 16-bit year.
  * LDT (Long Date Time, S7-1500) - 64-bit nanoseconds since 1970. 64 bits of
    nanoseconds is good until ~2262, so still not a 2038 problem.
  * S7 TIME - a 32-bit SIGNED millisecond value, but it's a *duration* (an
    elapsed interval), not an absolute epoch, so 2038 doesn't apply.

So whichever S7 time type is in use, the verdict is the same: not exposed to
the signed-32-bit-seconds 2038 overflow, for the stated reasons.

References:
    [1] S7comm / S7 data types (DATE_AND_TIME, DTL, LDT, TIME):
        https://support.industry.siemens.com/   (S7 data type reference)
    [2] Year 2038 problem:
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (S7comm)
Version: imported from y2038_inspector.VERSION
"""

from typing import List

from .base import TimeAnalysis, TimeFieldAnalyser, NOT_VULNERABLE


class S7commTimeAnalyser(TimeFieldAnalyser):
    """S7 time is BCD/structured or 64-bit ns - never 32-bit seconds."""

    PROTOCOL = "S7comm"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        reasoning = [
            "S7comm absolute-time types are structured or 64-bit wide, not a "
            "32-bit seconds counter:",
            "• DATE_AND_TIME (DT): 8 bytes of BCD calendar fields (year, month, "
            "day, hour, minute, second, ms, weekday).",
            "• DTL: a 12-byte struct - 16-bit year, calendar bytes, and 32-bit "
            "nanoseconds.",
            "• LDT: 64-bit nanoseconds since 1970 (good to ~2262).",
            "• S7 TIME is a 32-bit SIGNED millisecond value, but it is a "
            "duration, not an absolute epoch.",
            "None of these is a signed 32-bit seconds-since-1970 field, so the "
            "2038 rollover does not apply. Verdict: not exposed.",
        ]
        evidence: list = []

        # Light corroboration: S7comm-plus uses 0x72, classic S7comm 0x32, and
        # the S7 protocol id sits after the TPKT(4)+COTP(3) header. We just note
        # which dialect we saw; a full read-var/DT decode is for a later module.
        dt_like = 0
        try:
            for payload in samples:
                # After TPKT(4) + COTP data header(3), S7 PDU begins at offset 7.
                if len(payload) > 8 and payload[0] == 0x03 and payload[7] in (0x32, 0x72):
                    dt_like += 1
        except Exception:                          # noqa: BLE001
            pass
        if dt_like:
            evidence.append(
                f"{dt_like} sampled payload(s) carried an S7 PDU "
                "(protocol id 0x32/0x72); time types decode per the profile above."
            )
        else:
            evidence.append("No S7 PDU located in the sample; verdict rests on "
                            "the S7 data-type definitions.")

        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation="DATE_AND_TIME (8-byte BCD) / DTL (12-byte struct) / "
                           "LDT (64-bit ns since 1970)",
            bit_width=None,            # structured - no single integer width
            split="structured",
            epoch="calendar (DT/DTL) or 1970 nanoseconds (LDT)",
            unit="BCD / structured / nanoseconds",
            verdict=NOT_VULNERABLE,
            confidence=0.8 if dt_like else 0.7,
            reasoning=reasoning,
            evidence=evidence,
        )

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
modules/time_analysis/dnp3_time.py
==================================
Y2038 Inspector - Module 05: Time-Field Analysis for DNP3/TCP

DNP3 is the textbook example of why you can't assume "timestamp == 32-bit
seconds". DNP3 (IEEE 1815) defines its absolute time as **DNP3 Time**: a
6-octet (48-bit) UNSIGNED count of **milliseconds since 1970-01-01 00:00:00
UTC**. It turns up in the time objects - Group 50 (Time and Date), Group 51
(Time and Date CTO), Group 52 (Time Delay).

48 bits of milliseconds is an enormous range: it doesn't run out until some
time around the year 10889. The 2038 problem is specifically a *signed
32-bit seconds* overflow, and DNP3 uses neither 32 bits nor seconds - so
DNP3's standard time is simply not exposed to it. That's the conclusion this
module reaches, and it reaches it from the spec, not from guesswork.

(We still do a light look for Group 50/51 object headers in the sampled
application data, purely to add "yes, time objects were actually present"
as evidence. Full DNP3 object parsing - with its interleaved block CRCs - is
a job for a later decoder module; it isn't needed to reach the verdict.)

References:
    [1] DNP3 / IEEE 1815 - DNP3 Time is 6-byte ms since 1970-01-01 UTC:
        https://en.wikipedia.org/wiki/DNP3
    [2] Year 2038 problem (signed 32-bit seconds):
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (DNP3)
Version: imported from y2038_inspector.VERSION
"""

from typing import List

from .base import TimeAnalysis, TimeFieldAnalyser, NOT_VULNERABLE


class DNP3TimeAnalyser(TimeFieldAnalyser):
    """DNP3 absolute time is 48-bit ms since 1970 - well clear of 2038."""

    PROTOCOL = "DNP3/TCP"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        reasoning = [
            "DNP3 (IEEE 1815) carries absolute time as 'DNP3 Time': a 6-octet "
            "(48-bit) unsigned count of milliseconds since 1970-01-01 00:00 UTC.",
            "It appears in the time objects - Group 50 (Time and Date), Group "
            "51 (Time and Date CTO) and Group 52 (Time Delay).",
            "The 2038 problem is a SIGNED 32-bit SECONDS overflow. DNP3 time is "
            "neither 32-bit nor seconds: a 48-bit millisecond counter does not "
            "wrap until roughly the year 10889, so it cannot hit the 2038 "
            "boundary. Conclusion: not Y2038-exposed.",
        ]
        evidence: list = []

        # Soft check: do any sampled payloads contain a Group 50/51 object
        # header? Group number 50 = 0x32, 51 = 0x33, immediately followed by a
        # variation byte (1..4). This isn't a full parse - just corroboration.
        seen = 0
        try:
            for payload in samples:
                for g in (0x32, 0x33):
                    idx = payload.find(g)
                    while idx != -1 and idx + 1 < len(payload):
                        if payload[idx + 1] in (0x01, 0x02, 0x03, 0x04):
                            seen += 1
                            break
                        idx = payload.find(g, idx + 1)
        except Exception:                          # noqa: BLE001
            pass
        if seen:
            evidence.append(
                f"DNP3 Group 50/51 time-object header signatures seen in "
                f"{seen} sampled payload(s), consistent with the 48-bit "
                "millisecond time format."
            )
        else:
            evidence.append(
                "No Group 50/51 time objects spotted in the sample (time may "
                "simply not have been exchanged); verdict rests on the spec."
            )

        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation="48-bit unsigned milliseconds since 1970-01-01 UTC (DNP3 Time)",
            bit_width=48,
            split="single",
            epoch="1970-01-01 UTC",
            unit="milliseconds",
            verdict=NOT_VULNERABLE,
            confidence=0.85 if seen else 0.7,
            reasoning=reasoning,
            evidence=evidence,
        )

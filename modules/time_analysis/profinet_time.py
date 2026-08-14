# Y2038 Inspector — passive PCAP analysis for OT Y2038 epoch-overflow exposure.
# Copyright (C) 2026 Ewan Robionson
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
modules/time_analysis/profinet_time.py
======================================
Y2038 Inspector - Module 05: Time-Field Analysis for PROFINET/IP

PROFINET gets its time from PTP (Precision Time Protocol, IEEE 1588 - the
PROFINET profile of it). A PTP timestamp is 80 bits: a **48-bit unsigned
seconds** field plus a **32-bit nanoseconds** field. 48 bits of seconds is
good for hundreds of thousands of years, so it has no 2038 problem - the
seconds counter is simply far too wide to overflow a signed 32-bit time_t.

A non conformity worth mentioning: the PROFINET traffic this tool recognises
on UDP/34964 is the *acyclic* PN-IO channel (DCE/RPC - connect, read/write
records, control). That channel generally doesn't carry absolute wall-clock
time; PTP sync runs on its own, usually as raw-Ethernet frames (EtherType
0x88F7), which is outside this TCP/IP-focused recogniser. So for the acyclic
flow we report the protocol-family answer (PTP, 48-bit seconds, not exposed)
rather than claiming to have decoded a timestamp we wouldn't expect to see.

References:
    [1] IEEE 1588 / PTP timestamp = 48-bit seconds + 32-bit nanoseconds;
        PROFINET uses the PTP-based profile for clock sync:
        https://us.profinet.com/technology/profinet/
    [2] Year 2038 problem:
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (PROFINET)
Version: imported from y2038_inspector.VERSION
"""

from typing import List

from .base import TimeAnalysis, TimeFieldAnalyser, NOT_VULNERABLE


class ProfinetTimeAnalyser(TimeFieldAnalyser):
    """PROFINET time = PTP 48-bit seconds + 32-bit ns - not a 2038 field."""

    PROTOCOL = "PROFINET/IP"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        reasoning = [
            "PROFINET takes its time from PTP (IEEE 1588). A PTP timestamp is "
            "80 bits: a 48-bit unsigned seconds field plus a 32-bit "
            "nanoseconds field.",
            "A 48-bit seconds counter does not overflow a signed 32-bit time_t; "
            "it lasts hundreds of thousands of years, so there is no 2038 "
            "exposure in the seconds field.",
            "Note: the PROFINET we recognise here is the acyclic PN-IO channel "
            "on UDP/34964 (DCE/RPC records), which does not normally carry "
            "absolute wall-clock time - PTP sync runs separately, typically as "
            "raw-Ethernet 0x88F7 frames outside this TCP/IP recogniser. So this "
            "is the protocol-family answer, not a decoded packet timestamp.",
            "Verdict: not exposed.",
        ]
        evidence = [
            "Acyclic PN-IO (UDP/34964) was recognised; no absolute PTP "
            "timestamp is expected on this channel, so none was decoded."
        ]

        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation="PTP / IEEE-1588: 48-bit seconds + 32-bit nanoseconds",
            bit_width=48,                 # the seconds part (the 2038-relevant one)
            split="structured (48-bit s + 32-bit ns)",
            epoch="PTP epoch (1970-01-01, TAI)",
            unit="seconds + nanoseconds",
            verdict=NOT_VULNERABLE,
            confidence=0.7,
            reasoning=reasoning,
            evidence=evidence,
        )

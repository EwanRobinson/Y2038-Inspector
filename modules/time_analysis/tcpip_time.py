# Y2038 Inspector — passive PCAP analysis for OT Y2038/Y2036 epoch-overflow exposure.
# Copyright (C) 2026 Fuzzy Duck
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
modules/time_analysis/tcpip_time.py
===================================
Y2038 Inspector - Module 05: Time-Field Analysis for ordinary TCP/IP.

This is the fallback analyser. When a flow isn't one of the OT protocols we
recognise structurally, it still travels over TCP/IP - and application data on
top of TCP/IP can absolutely carry a Unix timestamp (a log line, a telemetry
record, a proprietary binary header). Those are exactly the fields exposed to
the 2038 signed-32-bit rollover, so it's worth scanning generic traffic too
rather than ignoring everything we didn't get a neat structural match on.

What we can and can't see here:
  * We see the application payload (what the engine sampled). The cross-packet
    deep scan (deep_scan.py, wired in by the dispatcher) walks it for a 32-bit
    value that decodes to a sane date at a fixed offset across packets and
    lands inside the capture's own time window - that's what turns a lucky
    byte pattern into a real embedded clock. A genuine hit is reported as a
    POTENTIAL 2038 exposure to confirm.
  * We do NOT see the TCP Timestamps option (RFC 7323). It lives in the TCP
    header, not the payload, and in any case TSval/TSecr are a monotonic
    counter seeded arbitrarily - not a wall-clock epoch - so they are not a
    2038/2036 concern. That's noted in the reasoning so it isn't mistaken for
    one.

So on its own this analyser reports UNKNOWN (nothing structural to decide on);
the deep-scan augmentation is what escalates it if an embedded epoch shows up.

References:
    [1] Year 2038 problem:
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html
    [2] TCP Extensions for High Performance - TCP Timestamps option, TSval/
        TSecr (RFC 7323, §3):
        https://www.rfc-editor.org/rfc/rfc7323
    [3] Transmission Control Protocol (RFC 9293):
        https://www.rfc-editor.org/rfc/rfc9293

Author:  Fuzzy Duck
Module:  05 - Time-Field Analysis (TCP/IP fallback)
Version: imported from y2038_inspector.VERSION
"""

from typing import List

from .base import TimeAnalysis, TimeFieldAnalyser, UNKNOWN


class TcpIpTimeAnalyser(TimeFieldAnalyser):
    """Fallback analyser for generic TCP/IP payloads (relies on the deep scan)."""

    PROTOCOL = "TCP/IP"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        n = len([s for s in samples if s])
        reasoning = [
            "This flow wasn't one of the structurally-recognised OT protocols, "
            "so it's treated as ordinary TCP/IP and its application payload is "
            "scanned generically for an embedded timestamp.",
            "TCP has its own Timestamps option (RFC 7323, TSval/TSecr), but "
            "those 32-bit values are a monotonic counter seeded arbitrarily at "
            "connection start - not a seconds-since-epoch clock - so they are "
            "not a 2038 or 2036 rollover concern and aren't treated as one. "
            "(They also live in the TCP header, not the payload we sample.)",
            "There's no fixed application-layer time structure to decide on "
            "here, so the structural verdict is UNKNOWN. The cross-packet deep "
            "scan runs on these same payloads and, if it finds a 32-bit epoch "
            "that decodes into the capture's time window, it raises this to a "
            "POTENTIAL 2038 exposure with the offset and decoded date.",
        ]
        evidence = [
            f"Scanned {n} generic TCP/IP payload(s) for an embedded epoch; "
            "see any 'deep scan' row below for a positive hit."
        ]
        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation="Generic TCP/IP payload (no fixed time structure)",
            bit_width=None, split="none",
            epoch="n/a (scanned for an embedded Unix epoch)",
            unit="n/a", verdict=UNKNOWN, confidence=0.4,
            reasoning=reasoning, evidence=evidence,
        )

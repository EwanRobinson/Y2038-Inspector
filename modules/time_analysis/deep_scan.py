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
modules/time_analysis/deep_scan.py
==================================
Y2038 Inspector - Module 05: deep payload scan for embedded timestamps

The per-protocol analysers look at where a protocol's *standard* time lives, 
if there is a place for it to live or exist.
But timestamps don't always sit where the spec says: a vendor may bury a Unix
epoch somewhere in the application payload, inside a record, a status block, a
tunnelled sub-message - encapsulated within the TCP/IP capture in a way the
structural parse walks straight past. This module goes looking for those.
this covers the issue of vendor proprietary, or non standard layouts. See if we
can didg deeper and get a firmer prediction.

The hard part is false positives. A random 32-bit value lands in the
"present-day Unix seconds" window (≈2017-2046) about one time in five, so a
naive byte-by-byte scan of a single packet is useless. The fix is to look
*across packets*: a real fixed-offset timestamp field shows up at the SAME
byte offset in many packets of a flow, with values that all cluster around
"now" (and usually tick upward). Random coincidences don't line up like that.

So the algorithm is: for each candidate (offset, width, endianness), pull the
value at that offset out of every sampled packet and ask "are most of these a
plausible present-day timestamp, clustered together?". Only then is it called
a hit. 64-bit milliseconds is reliable on its own (a random 64-bit value is
astronomically unlikely to look like a recent ms timestamp); 32-bit seconds
needs the stronger cross-packet agreement before we trust it.

References:
    [1] Year 2038 problem (signed 32-bit seconds):
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html
    [2] Python int.from_bytes (big/little-endian field extraction):
        https://docs.python.org/3/library/stdtypes.html#int.from_bytes

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (deep scan)
Version: imported from y2038_inspector.VERSION
"""

from typing import List

from .base import (
    plausible_unix_seconds, plausible_unix_millis, decode_unix, crosses_2038,
)

# A genuine timestamp field's values, across packets of one flow, sit close
# together in time. Random look-alikes scatter across the whole window. We
# require the plausible values to span no more than ~10 years to count them
# as one coherent field.
_CLUSTER_SPAN_S  = 10 * 365 * 24 * 3600
_CLUSTER_SPAN_MS = _CLUSTER_SPAN_S * 1000

# A live clock VARIES across packets; a constant protocol-framing field (a
# BVLC/MBAP header that happens to fall in the epoch range) barely moves. So a
# 32-bit candidate must show at least this many distinct values AND this much
# spread before we believe it's a clock rather than fixed framing. Without this
# a header like BACnet BVLC (0x810a0010 = 2038-08-08, identical in every
# packet) would be mis-reported as an embedded epoch.
_MIN_DISTINCT_32 = 6
_MIN_SPREAD_32_S = 60


def _coherent(values: List[int], span: int) -> bool:
    """True if the values cluster within `span` (i.e. not random scatter)."""
    return bool(values) and (max(values) - min(values) <= span)


def _varies_like_clock(values: List[int]) -> bool:
    """
    True if these values move enough to be a clock rather than a fixed header
    field. A constant (or 2-3 length-driven variants) fails both tests.
    """
    return (len(set(values)) >= _MIN_DISTINCT_32
            and (max(values) - min(values)) >= _MIN_SPREAD_32_S)


def scan_samples(samples: List[bytes], max_offset: int = 256,
                 max_samples: int = 600, capture_window=None) -> List[dict]:
    """
    Look for a fixed-offset embedded timestamp field across sampled packets.

    Parameters
    ----------
    samples : list[bytes]
        Application-layer payloads for one protocol/flow (already aligned by
        virtue of being the same protocol).
    max_offset : int
        How deep into the payload to look (timestamps live in headers/records,
        and scanning every offset of a huge payload would be wasteful).
    max_samples : int
        Hard cap on how many payloads to scan. A few hundred is more than
        enough to corroborate a field across packets, and it keeps the scan
        fast no matter how big the capture is.
    capture_window : tuple[float, float] | None
        (earliest, latest) packet epoch seconds for this capture. When given,
        a candidate is only kept if its decoded values land inside that window
        (with tolerance) for a clear majority of packets. This is the test
        that separates a genuine wall-clock from bytes that merely happen to
        fall in the plausible epoch range. Each surviving hit also reports
        whether it advances across packets (a live clock), in 'advances'.

    Returns
    -------
    list[dict]
        One entry per detected field: offset, width (32/64), endian, unit,
        fraction of packets that agreed, a sample value + decoded date,
        whether it varies/advances across packets, whether it's at/after 2038,
        and (when a window was given) in_window / in_window_fraction.
    """
    samples = [s for s in (samples or []) if s][:max_samples]
    if len(samples) < 2:
        return []                       # need at least two packets to corroborate

    # Window validation bounds. Tolerance is at least a day (to allow for time
    # zone / clock skew) or four times the capture span, whichever is larger.
    win = None
    if capture_window:
        lo, hi = capture_window
        if lo and hi and hi >= lo:
            tol = max(86_400.0, (hi - lo) * 4)
            win = (lo - tol, hi + tol)

    def _in_window_fraction(good, unit):
        if win is None:
            return 1.0
        lo, hi = win
        inside = 0
        for v in good:
            sec = (v / 1000.0) if unit == "milliseconds" else float(v)
            if lo <= sec <= hi:
                inside += 1
        return inside / len(good) if good else 0.0

    maxlen = max(len(s) for s in samples)
    scan_to = min(maxlen, max_offset)
    n = len(samples)
    hits: List[dict] = []

    for width, bits in ((8, 64), (4, 32)):
        for endian in ("big", "little"):
            for off in range(0, scan_to - width + 1):
                vals = [int.from_bytes(s[off:off + width], endian)
                        for s in samples if len(s) >= off + width]
                if len(vals) < max(3, n // 2):
                    continue

                if bits == 64:
                    good = [v for v in vals
                            if v > 0xFFFFFFFF and plausible_unix_millis(v)]
                    need, span, unit = max(2, len(vals) // 2), _CLUSTER_SPAN_MS, "milliseconds"
                else:
                    # Reject "round" values whose low 16 bits are zero: a real
                    # per-second Unix time essentially never lands exactly on a
                    # 65536-second boundary, but a 32-bit read that straddles the
                    # zero padding of a wider (e.g. big-endian 64-bit) field does
                    # - that's a misalignment artifact, not a clock.
                    good = [v for v in vals
                            if plausible_unix_seconds(v) and (v & 0xFFFF) != 0]
                    need, span, unit = max(3, int(0.8 * len(vals))), _CLUSTER_SPAN_S, "seconds"

                if len(good) >= need and _coherent(good, span):
                    # 32-bit seconds is the false-positive-prone case: a fixed
                    # header value in the epoch range would otherwise pass. Only
                    # trust it if it varies across packets like a real clock.
                    if bits == 32 and not _varies_like_clock(good):
                        continue
                    iwf = _in_window_fraction(good, unit)
                    # Window match is now a CONFIDENCE signal, not a hard gate.
                    # A device with a wrong or already-rolled-over clock is
                    # exactly what a 2038 audit wants to catch, and its
                    # timestamp won't sit inside the capture window - so we
                    # keep off-window hits but flag them. To keep coincidental
                    # byte patterns out, an off-window hit must be strongly
                    # corroborated (nearly every packet agrees).
                    in_window = (win is None) or (iwf >= 0.6)
                    if not in_window:
                        strong = (len(good) / len(vals)) >= 0.9 and len(good) >= 4
                        if not strong:
                            continue
                    sample_val = sorted(good)[len(good) // 2]
                    hits.append({
                        "offset": off, "width": bits, "endian": endian, "unit": unit,
                        "fraction": len(good) / len(vals),
                        "value": sample_val,
                        "date": decode_unix(sample_val, unit),
                        "varies": len(set(good)) > 1,
                        "advances": len(set(good)) > 1,
                        "in_window": in_window,
                        "off_window": (win is not None) and not in_window,
                        "in_window_fraction": round(iwf, 3),
                        "beyond_2038": (bits == 32 and any(crosses_2038(v) for v in good)),
                    })

    # A 32-bit hit sitting on (or 4 bytes into) a 64-bit hit is just half of
    # that 64-bit value - drop it so we don't double-report.
    sixtyfours = [h for h in hits if h["width"] == 64]
    def _half_of_64(h):
        return any(h["endian"] == s["endian"] and s["offset"] <= h["offset"] <= s["offset"] + 4
                   for s in sixtyfours)
    hits = [h for h in hits if h["width"] == 64 or not _half_of_64(h)]

    # A 32-bit seconds hit whose neighbouring 4 bytes are zero across the flow
    # is the low half of a 64-bit SECONDS field (present-day seconds fit in 32
    # bits, so the high word is 0x00000000). A 64-bit field is safe, so this
    # isn't a Y2038 exposure - drop it. Big-endian: zeros precede the value;
    # little-endian: zeros follow it.
    _zero = b"\x00\x00\x00\x00"
    def _low_half_of_64_seconds(h):
        off = h["offset"]
        if h["endian"] == "big":
            if off < 4:
                return False
            neigh = [s[off - 4:off] for s in samples if len(s) >= off + 4]
        else:
            neigh = [s[off + 4:off + 8] for s in samples if len(s) >= off + 8]
        if not neigh:
            return False
        return sum(1 for b in neigh if b == _zero) / len(neigh) >= 0.8
    hits = [h for h in hits if h["width"] == 64 or not _low_half_of_64_seconds(h)]

    # Strongest first: 64-bit (reliable) ahead of 32-bit, then by agreement.
    hits.sort(key=lambda h: (h["width"] == 64, h["fraction"]), reverse=True)
    return hits

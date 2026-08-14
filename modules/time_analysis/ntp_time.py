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
modules/time_analysis/ntp_time.py
=================================
Y2038 Inspector - Module 05: Time-Field Analysis for NTP / SNTP

Unlike the OT register protocols, NTP is *made* of time - its whole job is to
carry timestamps. An NTP packet holds four 64-bit timestamps (reference,
origin, receive, transmit), each one a 32-bit count of SECONDS SINCE 1900 plus
a 32-bit fraction (ref [1]).

The catch, and why this matters to a Year-2038 study, is the 32-bit seconds
half. It is NOT the Unix 1970 epoch and so does NOT roll over in 2038 - but it
*does* roll over when that 32-bit seconds field wraps at the end of NTP era 0:

    2036-02-07 06:28:16 UTC   (2^32 seconds after 1900-01-01)

That is the "Year 2036 problem": the same fixed-width-epoch failure mode as
Y2038, just on a different epoch and two years earlier. NTPv4 defines an era
number to differentiate wraps, but it is not carried in the on-wire 64-bit
timestamp, so equipment that doesn't track eras is exposed at 2036. On a
maritime network that leans on NTP for time sync, that is worth surfacing.

So this analyser decodes the timestamps to show the clock really is on the
wire and reads sensibly, and reports the verdict honestly: with respect to the
Unix 2038 rollover specifically, NTP is NOT vulnerable (wrong epoch) - but the
2036 NTP-era rollover is flagged prominently as the related exposure.

References:
    [1] RFC 5905 - NTPv4 (timestamp format, era, §6 and Figure 3):
        https://www.rfc-editor.org/rfc/rfc5905
    [2] Year 2038 problem:
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html
    [3] NTP era / 2036 rollover background:
        https://www.eecis.udel.edu/~mills/y2k.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (NTP)
Version: imported from y2038_inspector.VERSION
"""

import datetime
from typing import List, Optional, Tuple

from .base import (TimeAnalysis, TimeFieldAnalyser,
                   ROLLOVER_2036, NOT_VULNERABLE, UNKNOWN)

# Seconds between 1900-01-01 (NTP epoch) and 1970-01-01 (Unix epoch).
_NTP_DELTA = 2_208_988_800
# End of NTP era 0: the 32-bit seconds field wraps here.
_ERA0_END_UNIX = (1 << 32) - _NTP_DELTA          # = 2085978496 = 2036-02-07 06:28:16 UTC
# Plausible NTP-seconds window for "a recent, real timestamp" (~2008 .. era end).
_NTP_SEC_MIN = 3_400_000_000
_NTP_SEC_MAX = (1 << 32) - 1


def _decode_ntp_seconds(ntp_sec: int) -> Optional[str]:
    """A 32-bit NTP seconds value -> 'YYYY-MM-DD HH:MM:SS UTC' (era 0), or None."""
    if ntp_sec == 0:
        return None
    try:
        unix = ntp_sec - _NTP_DELTA
        return datetime.datetime.utcfromtimestamp(unix).strftime(
            "%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def _ts_at(payload: bytes, off: int) -> int:
    """The 32-bit seconds half of the 64-bit NTP timestamp at byte offset."""
    if len(payload) >= off + 4:
        return int.from_bytes(payload[off:off + 4], "big")
    return 0


class NtpTimeAnalyser(TimeFieldAnalyser):
    """Decode NTP/SNTP timestamps and flag the 2036 NTP-era rollover."""

    PROTOCOL = "NTP"

    # 64-bit timestamp field offsets within the NTP header (RFC 5905 Fig 8).
    _FIELDS = (("reference", 16), ("origin", 24), ("receive", 32), ("transmit", 40))

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        reasoning = [
            "NTP carries time directly: each packet holds four 64-bit "
            "timestamps (reference, origin, receive, transmit), each a 32-bit "
            "count of seconds since 1900 plus a 32-bit fraction.",
            "The 32-bit seconds half is NOT the Unix 1970 epoch, so it does "
            "not overflow a signed time_t in 2038. It DOES wrap when that "
            "field reaches 2^32 seconds after 1900 - the end of NTP era 0 - "
            "on 2036-02-07 06:28:16 UTC (the 'Year 2036 problem').",
        ]
        evidence: list = []

        decoded: List[Tuple[str, str]] = []     # (field, iso)
        versions, modes, strata = set(), set(), set()
        era_bits: set = set()                   # MSB of the 32-bit seconds field
        seen = 0
        for payload in samples:
            if len(payload) < 48:
                continue
            b0 = payload[0]
            vn, mode = (b0 >> 3) & 0x7, b0 & 0x7
            if not (1 <= vn <= 4 and 1 <= mode <= 5):
                continue
            seen += 1
            versions.add(vn)
            modes.add(mode)
            strata.add(payload[1])
            tx = _ts_at(payload, 40) or _ts_at(payload, 32)   # transmit, else receive
            if tx:
                era_bits.add((tx >> 31) & 0x1)   # top bit of seconds-since-1900
            for fname, off in self._FIELDS:
                iso = _decode_ntp_seconds(_ts_at(payload, off))
                if iso and len(decoded) < 64:
                    decoded.append((fname, iso))

        if seen == 0:
            reasoning.append("No well-formed NTP packets (valid version/mode, "
                             "≥48 bytes) were in the sample, so nothing to decode.")
            return TimeAnalysis(
                protocol=self.PROTOCOL,
                representation="NTP packet (none decodable in sample)",
                bit_width=None, split="none", epoch="1900-01-01 UTC (NTP)",
                unit="seconds", verdict=UNKNOWN, confidence=0.4,
                reasoning=reasoning, evidence=evidence,
            )

        # Lead the evidence with the rollover - it's the whole point.
        evidence.append(
            "⚠ Y2036: NTP timestamps use a 32-bit seconds-since-1900 field that "
            "OVERFLOWS on 2036-02-07 06:28:16 UTC (end of NTP era 0). This is the "
            "same fixed-width epoch-rollover failure as Y2038, two years earlier, "
            "and must be checked the same way."
        )
        # Era-bit marker: the MSB of the 32-bit seconds-since-1900. A live
        # present-day clock sits in the UPPER half of era 0 (1968-2036), so the
        # bit is 1. A 0 means the count is below 2^31 - for a running clock that
        # points to era 1 (past the 2036 wrap), i.e. the rollover is already in
        # effect. It's a quick tell for whether a device is emitting current- or
        # next-epoch timestamps.
        if era_bits == {1}:
            evidence.append(
                "Era-bit marker: SET (MSB=1) on all sampled packets -> NTP era 0, "
                "upper half (1968-2036) = the CURRENT epoch, running toward the "
                "2036 wrap. Expected for a correct present-day clock.")
        elif era_bits == {0}:
            evidence.append(
                "⚠ Era-bit marker: CLEAR (MSB=0) on all sampled packets -> the "
                "seconds count is below 2^31. For a live clock this points to the "
                "NEXT epoch (NTP era 1, past 2036-02-07) - a possible sign the "
                "era rollover is already in effect on this device.")
        elif era_bits == {0, 1}:
            evidence.append(
                "⚠ Era-bit marker: MIXED (MSB 0 and 1 both seen) -> some packets "
                "carry current-epoch (era 0) and some next-epoch (era 1) seconds "
                "values. Worth investigating: a clock straddling the 2036 boundary "
                "or inconsistent era handling across sources.")

        mode_names = {1: "sym-active", 2: "sym-passive", 3: "client",
                      4: "server", 5: "broadcast"}
        evidence.append(
            f"Decoded {seen} NTP packet(s): "
            f"version(s) {sorted(versions)}, "
            f"mode(s) {', '.join(mode_names.get(m, str(m)) for m in sorted(modes))}, "
            f"stratum(s) {sorted(strata)}."
        )

        # IMPORTANT (and a common misconception): the 2036 wrap is NOT
        # specific to any NTP version. The 32-bit unsigned seconds-since-1900
        # field is the packet data format used by every version up to and
        # including NTPv4, so all of them wrap on 2036-02-07 regardless of the
        # OS/app being 32- or 64-bit (RFC 5905; NTP.org "NTP Era"). The version
        # only affects whether a STANDARD era-handling framework exists to
        # interpret the wrap - and even in v4 the era number is not sent on the
        # wire, so correct handling still depends on the implementation.
        evidence.append(
            "The 2036 wrap is a property of the NTP packet format, common to "
            "ALL versions (v1-v4) - it is not version-specific. Versions seen "
            f"here: {sorted(versions)}."
        )
        pre_v4 = sorted(v for v in versions if v < 4)
        if pre_v4:
            evidence.append(
                f"Version(s) {pre_v4} pre-date NTPv4's era-numbering convention "
                "(RFC 5905), so there isn't even a standard framework to "
                "disambiguate the wrap - handling is entirely implementation "
                "-dependent. (v1 is legacy - worth noting on a maritime network.)"
            )
        if 4 in versions:
            evidence.append(
                "NTPv4 defines an era number to interpret timestamps across the "
                "wrap, but that era is NOT transmitted in the packet (true up to "
                "v4), so v4 is still subject to the same 2036 wrap on the wire; "
                "clients infer the era locally (±68-year assumption)."
            )
        # Show a couple of real decoded timestamps as proof the clock is live.
        shown = 0
        for fname, iso in decoded:
            if fname in ("transmit", "receive", "reference"):
                evidence.append(f"{fname} timestamp = {iso}")
                shown += 1
            if shown >= 3:
                break
        if shown == 0 and decoded:
            evidence.append(f"{decoded[0][0]} timestamp = {decoded[0][1]}")

        reasoning.append(
            "This is flagged as a Y2036 rollover exposure: the 32-bit "
            "seconds-since-1900 field reaches its maximum and wraps on "
            "2036-02-07. This affects EVERY NTP version (v1-v4) equally, "
            "because it is the packet timestamp format, not a version feature. "
            "NTPv4 adds an era-number convention to interpret the wrap, but the "
            "era is not carried in the packet, so any device that mis-infers "
            "the era (e.g. one booting with a dead clock) can mis-read time "
            "after 2036."
        )
        reasoning.append(
            "Note this is a DIFFERENT epoch from Unix Year-2038: NTP counts from "
            "1900, not 1970, so it does not overflow a signed Unix time_t in 2038. "
            "It is the same KIND of fixed-width rollover, just at 2036 - so it must "
            "be checked and remediated (era-aware clients, or replacement) on the "
            "same footing as a Y2038 exposure."
        )
        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation=("64-bit NTP timestamp; 32-bit seconds-since-1900 half "
                            "overflows 2036-02-07 (Y2036 rollover)"),
            bit_width=32, split="ntp-32+32", epoch="1900-01-01 UTC (NTP era 0)",
            unit="seconds", verdict=ROLLOVER_2036, confidence=0.9,
            reasoning=reasoning, evidence=evidence,
        )

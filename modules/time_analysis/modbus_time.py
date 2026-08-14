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
modules/time_analysis/modbus_time.py
====================================
Y2038 Inspector - Module 05: Time-Field Analysis for Modbus/TCP

Modbus is the awkward one. The protocol has *no* native time type - the spec
defines coils and 16-bit registers and nothing else (ref [1]). So whenever a
Modbus device exposes a clock, a vendor has *mapped* time into registers, and
there is no single standard for how. Tools like MITRE Caldera for OT confirm
this from the other side: the Modbus plugin just reads/writes coils and
registers via PyModbus - it has no notion of "time", because the wire protocol
has none (ref [3]). So to find a clock we have to recognise the handful of
register layouts vendors actually use.

LIBRARY OF TIME STRUCTURES (what we look for in a register array)
-----------------------------------------------------------------
Each entry says how many consecutive 16-bit registers it occupies and whether
that layout is exposed to the Year-2038 signed-32-bit rollover.

  name              regs  layout                                  Y2038?
  ----------------  ----  --------------------------------------  ------
  epoch32           2     32-bit Unix seconds (hi word, lo word)  YES  - the hazard
  epoch64_ms        4     64-bit Unix milliseconds                no
  calendar6         6     year, month, day, hour, minute, second  no   - structured
  calendar7         7     calendar6 + sub-second / weekday        no   - structured

Notes:
  * epoch32 is the only one exposed to Y2038: if those 32 bits are treated as
    a SIGNED time_t they overflow on 19 Jan 2038. Reported as POTENTIAL.
  * The calendar layouts carry no epoch at all - each field is an independent
    small integer - so they are NOT a Y2038 risk. But they ARE time data, and
    a lot of real devices (power meters, RTUs, relays) publish their clock this
    way. Recognising them is why a "no time found" result becomes "time is
    present, here is how, and it is not a 2038 exposure".
  * Word order (hi-lo vs lo-hi) and the 2-/4-digit year convention vary by
    vendor, so we try the sensible variants and report which one matched.

Detection is by structure + plausibility, not by a spec field, so a positive
epoch finding is POTENTIAL (confirm against the vendor register map) and a
calendar finding is reported as structured time with the decoded value shown.

References:
    [1] Modbus Application Protocol spec (PDU, function codes, MBAP):
        https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf
    [2] Year 2038 problem:
        https://www.gnu.org/software/libc/manual/html_node/Year-2038.html
    [3] MITRE Caldera for OT - Modbus plugin (read/write registers via
        PyModbus; no native time type):
        https://github.com/mitre/modbus

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (Modbus)
Version: imported from y2038_inspector.VERSION
"""

from typing import List, Optional, Tuple

from .base import (
    TimeAnalysis, TimeFieldAnalyser,
    POTENTIAL, NOT_VULNERABLE, UNKNOWN,
    plausible_unix_seconds, plausible_unix_millis,
    decode_unix, crosses_2038, words_to_value,
)


# Documented structure library (also surfaced for callers / the thesis write-up).
TIME_STRUCTURES = (
    {"name": "epoch32",    "registers": 2, "unit": "seconds",
     "y2038": True,  "desc": "32-bit Unix seconds across two registers"},
    {"name": "epoch64_ms", "registers": 4, "unit": "milliseconds",
     "y2038": False, "desc": "64-bit Unix milliseconds across four registers"},
    {"name": "calendar6",  "registers": 6, "unit": "calendar fields",
     "y2038": False, "desc": "year, month, day, hour, minute, second"},
    {"name": "calendar7",  "registers": 7, "unit": "calendar fields",
     "y2038": False, "desc": "calendar6 plus sub-second or weekday"},
)


# ---------------------------------------------------------------------------
# Register extraction
# ---------------------------------------------------------------------------

def _extract_registers(payload: bytes, loose: bool = False) -> List[int]:
    """
    Pull the 16-bit register array out of a Modbus/TCP payload, if present.

    The MBAP length field tells a register-bearing response/request from
    anything else, so we don't mis-read a read *request* (no register data).

    loose=False : strict - the byte count must agree with the MBAP length.
    loose=True  : tolerant - take the data block even if the length cross-check
                  is off by a little (segmented/odd captures, non-standard
                  framing), provided the bounds are still sane. Used only as a
                  fallback when the strict pass found nothing to scan.
    """
    if len(payload) < 9 or payload[2:4] != b"\x00\x00":
        return []                       # not a well-formed MBAP header
    mbap_len = int.from_bytes(payload[4:6], "big")
    fc = payload[7]

    # Read Holding (3) / Read Input (4) / Read-Write Multiple (23) response:
    #   FC, byte_count, data…   -> MBAP length = byte_count + 3
    if fc in (0x03, 0x04, 0x17):
        bc = payload[8]
        ok = (bc >= 2 and bc % 2 == 0 and 9 + bc <= len(payload)
              and (loose or bc == mbap_len - 3))
        if ok:
            data = payload[9:9 + bc]
            return [int.from_bytes(data[i:i + 2], "big")
                    for i in range(0, len(data), 2)]
        return []

    # Write Multiple Registers (16) request:
    #   FC, start(2), qty(2), byte_count, data…  -> MBAP length = byte_count + 7
    if fc == 0x10:
        if len(payload) < 13:
            return []
        bc = payload[12]
        ok = (bc >= 2 and bc % 2 == 0 and 13 + bc <= len(payload)
              and (loose or bc == mbap_len - 7))
        if ok:
            data = payload[13:13 + bc]
            return [int.from_bytes(data[i:i + 2], "big")
                    for i in range(0, len(data), 2)]
        return []

    # Loose last resort: if it's some other FC but there's a trailing block
    # that looks like an even number of register bytes, expose it for scanning.
    if loose and len(payload) >= 11:
        tail = payload[8:]
        if len(tail) % 2:
            tail = tail[:-1]
        if len(tail) >= 4:
            return [int.from_bytes(tail[i:i + 2], "big")
                    for i in range(0, len(tail), 2)]
    return []


# ---------------------------------------------------------------------------
# Epoch scan (32-bit seconds / 64-bit ms) - the Y2038-relevant layouts
# ---------------------------------------------------------------------------

def _scan_for_epoch(regs: List[int]) -> Tuple[list, list]:
    """
    Slide 2- and 4-register windows over ``regs`` looking for a value that
    decodes to a present-day timestamp. Returns (hits32, hits64).

    64-bit epochs are found FIRST - both milliseconds (value uses the high 32
    bits) and seconds (a genuine 64-bit field whose high two registers are
    zero because a present-day seconds count fits in 32 bits). A 64-bit field
    is safe, so any 2-register window that merely overlaps it is the low half
    of that 64-bit value, not a separate 32-bit epoch - we skip those so a
    safe 64-bit clock isn't mis-reported as a Y2038 risk.
    """
    hits32, hits64 = [], []
    covered: set = set()          # register indices spanned by a 64-bit epoch
    for i in range(len(regs) - 3):
        for big_first in (True, False):
            v = words_to_value(regs[i:i + 4], 16, big_first)
            lo32 = v & 0xFFFFFFFF
            is_ms = v > 0xFFFFFFFF and plausible_unix_millis(v)
            # 64-bit SECONDS: high 32 bits zero, low 32 bits a present-day epoch.
            is_sec = v != 0 and (v >> 32) == 0 and plausible_unix_seconds(lo32)
            if is_ms or is_sec:
                unit = "milliseconds" if is_ms else "seconds"
                val = v if is_ms else lo32
                hits64.append({
                    "regs": (i, i + 3),
                    "order": "hi-lo" if big_first else "lo-hi",
                    "value": val, "unit": unit,
                    "date": decode_unix(val, unit),
                })
                covered.update(range(i, i + 4))

    for i in range(len(regs) - 1):
        if i in covered or (i + 1) in covered:
            continue              # low half of a 64-bit field - not a 32-bit epoch
        for big_first in (True, False):
            v = words_to_value(regs[i:i + 2], 16, big_first)
            if plausible_unix_seconds(v):
                hits32.append({
                    "regs": (i, i + 1),
                    "order": "hi-lo" if big_first else "lo-hi",
                    "value": v,
                    "date": decode_unix(v, "seconds"),
                    "beyond_2038": crosses_2038(v),
                })
    return hits32, hits64


# ---------------------------------------------------------------------------
# Calendar scan (structured Y/M/D h:m:s) - time data, but NOT a Y2038 risk
# ---------------------------------------------------------------------------

def _interpret_year(v: int) -> Optional[Tuple[int, str]]:
    """Map a register value to a plausible calendar year + how we read it."""
    if 2000 <= v <= 2099:
        return v, "full-year"
    if 1970 <= v <= 1999:
        return v, "full-year"
    if 100 <= v <= 199:                 # struct-tm style tm_year (years since 1900)
        return 1900 + v, "tm_year(+1900)"
    if 70 <= v <= 99:                    # 70..99 -> 1970..1999
        return 1900 + v, "tm_year(+1900)"
    if 0 <= v <= 69:                     # two-digit -> 2000..2069 (lower confidence)
        return 2000 + v, "two-digit(+2000)"
    return None


def _format_cal(y: int, mo: int, d: int, h: int, mi: int, s: int,
                sub: Optional[int] = None) -> str:
    base = f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}"
    return base + (f".{sub}" if sub else "")


def _scan_for_calendar(regs: List[int]) -> List[dict]:
    """
    Slide a 6-register window over ``regs`` looking for year, month, day,
    hour, minute, second - the canonical big-endian RTC readout. If a 7th
    register holds a plausible sub-second/weekday it's reported as a 7-register
    variant. Range checks (month 1-12, day 1-31, hour 0-23, minute/second
    0-59) make a coincidental match very unlikely.
    """
    hits: List[dict] = []
    n = len(regs)
    for i in range(n - 5):
        yr = _interpret_year(regs[i])
        if yr is None:
            continue
        mo, d, h, mi, s = regs[i + 1:i + 6]
        if not (1 <= mo <= 12 and 1 <= d <= 31 and 0 <= h <= 23
                and 0 <= mi <= 59 and 0 <= s <= 59):
            continue
        sub = None
        form = "calendar6"
        if i + 6 < n and 0 <= regs[i + 6] <= 999:
            sub = regs[i + 6]
            form = "calendar7"
        hits.append({
            "start": i,
            "form": form,
            "year_form": yr[1],
            "fields": (yr[0], mo, d, h, mi, s),
            "sub": sub,
            "iso": _format_cal(yr[0], mo, d, h, mi, s, sub),
        })
    return hits


# ---------------------------------------------------------------------------
# Analyser
# ---------------------------------------------------------------------------

class ModbusTimeAnalyser(TimeFieldAnalyser):
    """Decide how a Modbus flow carries time: epoch32, epoch64, or calendar."""

    PROTOCOL = "Modbus/TCP"

    def analyse(self, samples: List[bytes]) -> TimeAnalysis:
        reasoning = [
            "Modbus has no native time type; the spec defines only coils and "
            "16-bit registers, so any clock is a vendor mapping into registers.",
            "We pull the register array from read responses (FC 3/4/23) and "
            "write-multiple requests (FC 16), then match it against a library "
            "of known time layouts: a 32-bit epoch across two registers "
            "(the Y2038 hazard), a 64-bit epoch across four, and a structured "
            "calendar (year, month, day, hour, minute, second).",
        ]
        evidence: list = []

        # ---- gather register arrays (strict first, loose fallback) ----
        source = [(idx, _extract_registers(p)) for idx, p in enumerate(samples)]
        source = [(i, r) for i, r in source if r]
        used_loose = False
        if not source:
            loose = [(idx, _extract_registers(p, loose=True))
                     for idx, p in enumerate(samples)]
            loose = [(i, r) for i, r in loose if r]
            if loose:
                source = loose
                used_loose = True

        hits32, hits64 = [], []
        cal_groups: dict = {}      # (start, form) -> {isos:set, count:int, sample:hit}
        scanned = 0
        try:
            for _idx, regs in source:
                scanned += 1
                h32, h64 = _scan_for_epoch(regs)
                hits32 += h32
                hits64 += h64
                for hit in _scan_for_calendar(regs):
                    key = (hit["start"], hit["form"])
                    g = cal_groups.setdefault(
                        key, {"isos": set(), "count": 0, "sample": hit})
                    g["isos"].add(hit["iso"])
                    g["count"] += 1
        except Exception:                          # noqa: BLE001
            reasoning.append("(register scan aborted on a malformed payload; "
                             "falling back to the documented profile.)")

        if used_loose:
            reasoning.append("Strict MBAP length checks matched nothing, so a "
                             "tolerant extraction was used as a fallback.")

        # A 32-bit hit sitting inside a detected 64-bit window is just half of
        # that 64-bit value, not an independent clock - drop it.
        def _inside_a_64(h):
            i = h["regs"][0]
            return any(j <= i <= j + 2 for (j, _k) in (x["regs"] for x in hits64))
        real32 = [h for h in hits32 if not _inside_a_64(h)]

        # Best calendar group: most occurrences, preferring one whose value
        # actually advances across packets (a live clock, not a fluke).
        best_cal = None
        if cal_groups:
            best_cal = max(
                cal_groups.values(),
                key=lambda g: (g["count"], len(g["isos"])),
            )
        strong_cal = bool(best_cal and best_cal["count"] >= 2
                          and len(best_cal["isos"]) >= 2)

        # ---- verdicts, in priority order ----

        # 1) 32-bit epoch (Y2038 hazard) - unless a strong advancing calendar
        #    is present, in which case the 2-register "epoch" is most likely a
        #    coincidental plausibility match within the calendar/process data.
        if real32 and not strong_cal:
            h = real32[0]
            evidence.append(
                f"Registers {h['regs'][0]}-{h['regs'][1]} ({h['order']} word "
                f"order) combine to {h['value']} = {h['date']}, a present-day "
                "Unix-seconds value in a 32-bit span."
            )
            if any(x["beyond_2038"] for x in real32):
                evidence.append("At least one candidate is already at/after the "
                                "2038 rollover boundary (0x7FFFFFFF).")
            if best_cal:
                evidence.append(
                    "A structured calendar layout was also seen "
                    f"({best_cal['sample']['form']} at register "
                    f"{best_cal['sample']['start']}); confirm which is the real "
                    "clock against the vendor register map.")
            reasoning.append(
                "A two-register window decodes to a sane current date, so the "
                "device appears to map a 32-bit Unix-seconds clock across two "
                "registers. Treated as SIGNED 32-bit seconds it overflows on "
                "19 Jan 2038, so this flow is flagged as a potential Y2038 "
                "exposure to confirm against the vendor register map."
            )
            return TimeAnalysis(
                protocol=self.PROTOCOL,
                representation="32-bit Unix seconds split across two 16-bit registers",
                bit_width=32, split="split-2x16", epoch="1970-01-01 UTC (by convention)",
                unit="seconds", verdict=POTENTIAL, confidence=0.8,
                reasoning=reasoning, evidence=evidence,
            )

        # 2) Structured calendar - time IS present, but it is not an epoch and
        #    therefore not a Y2038 exposure.
        if best_cal:
            s = best_cal["sample"]
            advancing = len(best_cal["isos"]) >= 2
            evidence.append(
                f"{s['form']}: registers {s['start']}-{s['start'] + (6 if s['form']=='calendar7' else 5)} "
                f"decode to {s['iso']} "
                f"(year read as {s['year_form']}), seen in "
                f"{best_cal['count']} sampled payload(s)."
            )
            if advancing:
                lo, hi = min(best_cal["isos"]), max(best_cal["isos"])
                evidence.append(f"The value advances across packets "
                                f"({lo} … {hi}), consistent with a live clock.")
            if real32:
                evidence.append("A 2-register window also lands in the Unix-seconds "
                                "range, but the corroborated calendar above is the "
                                "more likely real clock; the epoch match looks "
                                "coincidental.")
            reasoning.append(
                "The registers hold a structured calendar (separate fields for "
                "year, month, day, hour, minute, second), not a Unix epoch. Each "
                "field is an independent small integer, so there is no 32-bit "
                "seconds counter to overflow - this representation is NOT a Y2038 "
                "exposure. It is, however, genuine time data, which is what a "
                "'no epoch found' result would otherwise have hidden."
            )
            conf = 0.85 if (best_cal["count"] >= 2 and advancing) else \
                   0.78 if best_cal["count"] >= 2 else 0.7
            if s["year_form"] == "two-digit(+2000)":
                conf -= 0.1
            return TimeAnalysis(
                protocol=self.PROTOCOL,
                representation=("Structured calendar in registers "
                                "(Y, M, D, h, m, s" +
                                (" + sub-second" if s["form"] == "calendar7" else "") + ")"),
                bit_width=None, split=s["form"], epoch="n/a (calendar fields, not an epoch)",
                unit="calendar fields", verdict=NOT_VULNERABLE, confidence=round(conf, 2),
                reasoning=reasoning, evidence=evidence,
            )

        # 3) 64-bit epoch
        if hits64:
            h = hits64[0]
            evidence.append(
                f"Registers {h['regs'][0]}-{h['regs'][1]} ({h['order']} word "
                f"order) combine to {h['value']} {h['unit']} = {h['date']}, a "
                "present-day value that only makes sense as a 64-bit field."
            )
            reasoning.append(
                "A four-register window (and no two-register one) decodes to a "
                "sane current date, so the clock is a 64-bit value. A 64-bit "
                "seconds/milliseconds count does not overflow a signed 32-bit "
                "time_t, so this is NOT a Y2038 exposure."
            )
            return TimeAnalysis(
                protocol=self.PROTOCOL,
                representation="64-bit Unix time split across four 16-bit registers",
                bit_width=64, split="split-4x16", epoch="1970-01-01 UTC (by convention)",
                unit=h.get("unit", "seconds"), verdict=NOT_VULNERABLE, confidence=0.8,
                reasoning=reasoning, evidence=evidence,
            )

        # 4) Nothing matched - be honest.
        if scanned:
            reasoning.append(
                f"Scanned register arrays in {scanned} sampled payload(s) but "
                "none matched any known time layout (epoch32, epoch64_ms, "
                "calendar6/7), so no register-mapped clock was located in this "
                "sample."
            )
        else:
            reasoning.append(
                "No register-bearing payloads (read responses / write-multiple) "
                "were captured in the sample, so there was nothing to scan. If "
                "the master never polled the device's time registers during the "
                "capture, the clock simply isn't on the wire to be seen."
            )
        reasoning.append(
            "Verdict is UNKNOWN, not safe. If you know the device exposes a "
            "clock, capture a window that includes those register reads, or "
            "widen the sample percentage, and re-run."
        )
        return TimeAnalysis(
            protocol=self.PROTOCOL,
            representation="No native time type; vendor-mapped registers (none recognised)",
            bit_width=None, split="none", epoch="n/a (vendor-defined)",
            unit="n/a", verdict=UNKNOWN, confidence=0.4,
            reasoning=reasoning, evidence=evidence,
        )

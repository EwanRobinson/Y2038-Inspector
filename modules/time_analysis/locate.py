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
modules/time_analysis/locate.py
===============================
Y2038 Inspector - locate the exact bytes that prove a time-field verdict.

Given one packet's application payload and the protocol it was attributed to,
this returns ONLY the byte ranges that are the time evidence - the timestamp
/ epoch / calendar field itself (and, for NTP, the version + era bit that
govern the rollover). Pure protocol framing (function codes, TPKT/COTP,
link headers) is deliberately NOT highlighted: the point of the shading is to
show the time field that supports the analysis, nothing else. If a packet
carries no time field, nothing is returned and the detail window says so.

For the protocols whose time is NOT a 32-bit epoch (DNP3, S7, BACnet), the
highlighted field is itself the evidence that they're safe. Scan-based finds
are single-packet and flagged "confirm across packets".

References:
    [1] Modbus Application Protocol V1.1b3:
        https://modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf
    [2] NTPv4 packet format (RFC 5905, Fig. 8):
        https://www.rfc-editor.org/rfc/rfc5905
    [3] IEEE 1815 (DNP3) - Time and Date objects (group 50/51).
    [4] ISO 9506 MMS / IEC 61850-8-1 - UtcTime.
    [5] S7comm - DATE_AND_TIME (BCD) / DTL / LDT.
    [6] ANSI/ASHRAE 135 (BACnet) - Date & Time application tags.

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (byte locator)
"""

import datetime
from typing import List, Dict

from .base import plausible_unix_seconds, decode_unix

_NTP_DELTA = 2_208_988_800
_MS_LO, _MS_HI = 1_500_000_000_000, 2_400_000_000_000   # ~2017..~2046 in ms


def locate_time_fields(protocol: str, payload: bytes,
                       include_generic: bool = False) -> List[Dict]:
    """
    Return annotations for the TIME bytes in `payload` (offset, length, label,
    comment). Only genuine time fields are returned - never protocol framing.

    include_generic=True adds a fallback embedded-epoch scan when the
    structured locator finds nothing - used by the packet-detail window so an
    embedded timestamp (deep-scan evidence) can still be examined per packet.
    The colour-coding path leaves it False so shading stays precise.

    Returns [] when there's no time field; never raises.
    """
    if not payload:
        return []
    try:
        fn = {
            "Modbus/TCP":   _locate_modbus,
            "NTP":          _locate_ntp,
            "MMS/IEC61850": _locate_mms,
            "DNP3/TCP":     _locate_dnp3,
            "S7comm":       _locate_s7,
            "BACnet/IP":    _locate_bacnet,
            "PROFINET/IP":  _locate_profinet,
        }.get(protocol, _locate_generic)
        res = fn(payload)
        if not res and include_generic and fn is not _locate_generic:
            res = _locate_generic(payload)
        return res
    except Exception:                              # noqa: BLE001
        return []


def has_time_evidence(protocol: str, payload: bytes) -> bool:
    """
    Fast boolean for the Module 01 colour-coding: does this packet carry a
    STRUCTURED time field? (No generic scan - that's too noisy to shade rows
    with; embedded evidence is coloured post-analysis at the confirmed offset.)
    """
    try:
        return bool(locate_time_fields(protocol, payload, include_generic=False))
    except Exception:                              # noqa: BLE001
        return False


def epoch_offsets(payload: bytes, limit: int = 128, cap: int = 8) -> tuple:
    """
    Offsets (< limit) where a plausible 32-bit Unix epoch sits, big- or
    little-endian. Recorded cheaply per packet at load time so that, once the
    deep scan confirms WHICH offset is the real embedded clock, Module 01 can
    colour exactly the rows that carry it. Capped for speed/memory.
    """
    out = []
    end = min(len(payload) - 4, limit)
    off = 0
    while off <= end and len(out) < cap:
        for endian in ("big", "little"):
            if plausible_unix_seconds(int.from_bytes(payload[off:off + 4], endian)):
                out.append(off)
                break
        off += 1
    return tuple(out)


# ---------------------------------------------------------------------------
# Modbus/TCP - register-mapped time only (Modbus has no native time type)
# ---------------------------------------------------------------------------

def _modbus_regs_and_base(payload: bytes):
    """
    Registers + the byte offset they start at, mirroring the analyser's
    extraction (strict rules, then the loose fallbacks it uses). Returns
    (registers, base_offset) or (None, None).
    """
    if len(payload) < 9 or payload[2:4] != b"\x00\x00":
        return None, None
    fc = payload[7]
    if fc in (0x03, 0x04, 0x17):                     # read responses -> base 9
        bc = payload[8]
        if bc >= 2 and bc % 2 == 0 and 9 + bc <= len(payload):
            data = payload[9:9 + bc]
            return [int.from_bytes(data[i:i + 2], "big")
                    for i in range(0, len(data), 2)], 9
    if fc == 0x10 and len(payload) >= 13:            # write-multiple -> base 13
        bc = payload[12]
        if bc >= 2 and bc % 2 == 0 and 13 + bc <= len(payload):
            data = payload[13:13 + bc]
            return [int.from_bytes(data[i:i + 2], "big")
                    for i in range(0, len(data), 2)], 13
    if len(payload) >= 11:                            # loose fallback -> base 8
        tail = payload[8:]
        if len(tail) % 2:
            tail = tail[:-1]
        if len(tail) >= 4:
            return [int.from_bytes(tail[i:i + 2], "big")
                    for i in range(0, len(tail), 2)], 8
    return None, None


def _locate_modbus(payload: bytes) -> List[Dict]:
    from .modbus_time import _scan_for_calendar, _scan_for_epoch
    out: List[Dict] = []
    regs, base = _modbus_regs_and_base(payload)
    if not regs or base is None:
        return out

    for hit in _scan_for_calendar(regs):
        i = hit["start"]
        nreg = 7 if hit["form"] == "calendar7" else 6
        out.append({
            "offset": base + i * 2, "length": nreg * 2,
            "label": f"Modbus registers {i}..{i + nreg - 1} - structured calendar",
            "comment": (f"Decodes to {hit['iso']} as separate Y/M/D h:m:s "
                        "registers. Separate fields, no 32-bit seconds counter "
                        "-> NOT a 2038/2036 rollover, but this IS the clock."),
        })
    ep32, ep64 = _scan_for_epoch(regs)
    for h in ep32[:1]:
        i = h["regs"][0]
        out.append({
            "offset": base + i * 2, "length": 4,
            "label": f"Modbus registers {i}..{i + 1} - 32-bit epoch ({h['order']} word order)",
            "comment": (f"Registers {i}-{i + 1} ({h['order']}) combine to "
                        f"{h['value']} = {h['date']}. Signed 32-bit Unix seconds "
                        "overflow 2038-01-19 03:14:07 UTC -> POTENTIAL Y2038. "
                        "(The two 16-bit words are contiguous here; the value is "
                        "assembled per the word order noted.)"),
        })
    for h in ep64[:1]:
        i = h["regs"][0]
        out.append({
            "offset": base + i * 2, "length": 8,
            "label": f"Modbus registers {i}..{i + 3} - 64-bit time",
            "comment": (f"Four registers = {h['value']} {h.get('unit', '')} = "
                        f"{h['date']}. 64-bit -> not 2038-exposed."),
        })
    return out


# ---------------------------------------------------------------------------
# NTP - version + era bit + the timestamps (all govern the rollover)
# ---------------------------------------------------------------------------

def _ntp_iso(sec: int):
    if sec == 0:
        return None
    try:
        return datetime.datetime.utcfromtimestamp(sec - _NTP_DELTA).strftime(
            "%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def _locate_ntp(payload: bytes) -> List[Dict]:
    if len(payload) < 48:
        return []
    out: List[Dict] = []
    b0 = payload[0]
    li, vn, mode = (b0 >> 6) & 0x3, (b0 >> 3) & 0x7, b0 & 0x7
    mode_name = {1: "sym-active", 2: "sym-passive", 3: "client",
                 4: "server", 5: "broadcast"}.get(mode, str(mode))
    out.append({
        "offset": 0, "length": 1,
        "label": f"LI/VN/Mode = 0x{b0:02x}  ->  NTP VERSION {vn} (mode {mode}/{mode_name}, LI {li})",
        "comment": (f"Bits 5-3 carry the version ({vn}). The 2036 rollover is the "
                    "same for every version v1-v4 - it's the packet timestamp "
                    "format, not a version feature. v4 adds an era-number "
                    "convention (not on the wire); v1-v3 don't."),
    })
    for name, off in (("reference", 16), ("origin", 24),
                      ("receive", 32), ("transmit", 40)):
        sec = int.from_bytes(payload[off:off + 4], "big")
        iso = _ntp_iso(sec)
        if iso is None:
            continue
        era_bit = (payload[off] >> 7) & 0x1
        era_word = ("SET -> era 0, current epoch (1968-2036)" if era_bit
                    else "CLEAR -> would indicate era 1, NEXT epoch (post-2036)")
        out.append({
            "offset": off, "length": 1,
            "label": f"{name} seconds - ERA byte  (era/MSB bit = {era_bit}: {era_word})",
            "comment": (f"Top byte of the 32-bit seconds-since-1900 count; its MSB "
                        f"(the 'era bit') is {era_bit}. When 1, the clock is in the "
                        "upper half of NTP era 0 (1968-2036) - the current epoch, "
                        "running toward the wrap. When 0 on a live clock it points "
                        "to era 1 (past 2036-02-07 06:28:16 UTC), i.e. the rollover "
                        "already in effect. The field wraps era 0 -> era 1 when the "
                        "32-bit count overflows."),
        })
        out.append({
            "offset": off + 1, "length": 3,
            "label": f"{name} seconds - low 24 bits",
            "comment": (f"Rest of the 32-bit seconds-since-1900 field; the whole "
                        f"field decodes to {iso}. (Next 4 bytes = fraction.)"),
        })
    return out


# ---------------------------------------------------------------------------
# MMS / IEC 61850 - UtcTime (32-bit SecondSinceEpoch) only
# ---------------------------------------------------------------------------

def _locate_mms(payload: bytes) -> List[Dict]:
    for off in range(0, min(len(payload) - 4, 256)):
        v = int.from_bytes(payload[off:off + 4], "big")
        if plausible_unix_seconds(v):
            return [{
                "offset": off, "length": 4,
                "label": f"IEC 61850 UtcTime - SecondSinceEpoch @ offset {off}",
                "comment": (f"32-bit seconds-since-1970 = {decode_unix(v, 'seconds')} "
                            "(next bytes = fraction + quality). Unsigned it wraps "
                            "in 2106; held in a SIGNED 32-bit int it overflows on "
                            "2038-01-19 - the Y2038 hazard. Single packet - "
                            "confirm across packets."),
            }]
    return []


# ---------------------------------------------------------------------------
# DNP3 - 48-bit ms-since-1970 time object only
# ---------------------------------------------------------------------------

def _locate_dnp3(payload: bytes) -> List[Dict]:
    for off in range(10, min(len(payload) - 6, 256)):
        v = int.from_bytes(payload[off:off + 6], "little")
        if _MS_LO <= v <= _MS_HI:
            return [{
                "offset": off, "length": 6,
                "label": f"DNP3 48-bit time @ offset {off}",
                "comment": (f"6-byte little-endian ms-since-1970 = "
                            f"{decode_unix(v, 'milliseconds')}. 48-bit ms -> not a "
                            "32-bit seconds field, so not 2038-exposed. Single "
                            "packet - confirm across packets."),
            }]
    return []


# ---------------------------------------------------------------------------
# S7comm - BCD DATE_AND_TIME only
# ---------------------------------------------------------------------------

def _bcd(b: int):
    hi, lo = b >> 4, b & 0xF
    return hi * 10 + lo if hi <= 9 and lo <= 9 else None


def _locate_s7(payload: bytes) -> List[Dict]:
    for off in range(10, min(len(payload) - 8, 256)):
        yr, mo, dy = _bcd(payload[off]), _bcd(payload[off + 1]), _bcd(payload[off + 2])
        hh, mm, ss = _bcd(payload[off + 3]), _bcd(payload[off + 4]), _bcd(payload[off + 5])
        if None in (yr, mo, dy, hh, mm, ss):
            continue
        if 1 <= mo <= 12 and 1 <= dy <= 31 and hh <= 23 and mm <= 59 and ss <= 59:
            full = (2000 + yr) if yr < 90 else (1900 + yr)
            return [{
                "offset": off, "length": 8,
                "label": f"S7 DATE_AND_TIME (BCD) @ offset {off}",
                "comment": (f"BCD calendar ~{full}-{mo:02d}-{dy:02d} "
                            f"{hh:02d}:{mm:02d}:{ss:02d}. Separate BCD fields, not a "
                            "32-bit epoch -> not 2038-exposed. Single packet - "
                            "confirm against the S7 job/ack."),
            }]
    return []


# ---------------------------------------------------------------------------
# BACnet/IP - structured Date/Time application tags only
# ---------------------------------------------------------------------------

def _locate_bacnet(payload: bytes) -> List[Dict]:
    out: List[Dict] = []
    for tag, name in ((0xA4, "Date"), (0xB4, "Time")):
        idx = payload.find(bytes([tag]))
        if 0 <= idx and idx + 5 <= len(payload):
            out.append({
                "offset": idx, "length": 5,
                "label": f"BACnet {name} tag 0x{tag:02x} (structured)",
                "comment": (f"Application-tagged {name}: one octet per field. "
                            "Structured, not a 32-bit seconds count -> not "
                            "2038-exposed. Single packet - confirm in context."),
            })
    return out


# ---------------------------------------------------------------------------
# PROFINET/IP - wall-clock time is PTP (not in the PN frame); nothing to shade
# ---------------------------------------------------------------------------

def _locate_profinet(payload: bytes) -> List[Dict]:
    return []


# ---------------------------------------------------------------------------
# Generic - a plausible embedded 32-bit Unix epoch (single packet)
# ---------------------------------------------------------------------------

def _locate_generic(payload: bytes) -> List[Dict]:
    out: List[Dict] = []
    limit = min(len(payload) - 4, 256)
    off = 0
    while off <= limit and len(out) < 6:
        for endian in ("big", "little"):
            v = int.from_bytes(payload[off:off + 4], endian)
            if plausible_unix_seconds(v):
                out.append({
                    "offset": off, "length": 4,
                    "label": f"possible 32-bit epoch @ offset {off} ({endian}-endian)",
                    "comment": (f"Decodes to {decode_unix(v, 'seconds')} as Unix "
                                "seconds - a POSSIBLE embedded timestamp (single "
                                "packet, unconfirmed). If it's a signed 32-bit "
                                "epoch it's exposed to 2038; corroborate across "
                                "packets."),
                })
                break
        off += 1
    return out

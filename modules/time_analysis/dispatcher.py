# Y2038 Inspector — passive PCAP analysis for OT Y2038 epoch-overflow exposure.
# Copyright (C) 2026 Ewan Robinson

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
modules/time_analysis/dispatcher.py
=================================
Y2038 Inspector - Module 05: Time-Field Analysis - dispatcher implementation

This sub-package answers one question per protocol: is its time handling
exposed to the Year-2038 problem, and why? Each protocol has its own analyser
module (modbus_time, dnp3_time, s7comm_time, bacnet_time, profinet_time) so
the protocol-specific reasoning stays in one obvious place and new protocols
slot in by adding a module and a line to the registry below.

The analysers are meant to be called *after* Module 03 has decided which
protocol a flow is - you pass in the protocol name and a handful of sampled
application-layer payloads for it, and get back a TimeAnalysis with the
verdict and the full reasoning behind it.

References:
    [1] Python packages:
        https://docs.python.org/3/reference/import.html

Author:  Ewan Robinson
Module:  05 - Time-Field Analysis (dispatcher)
Version: imported from y2038_inspector.VERSION
"""

from typing import Dict, List, Optional

try:
    from modules.logsetup import get_logger
    _log = get_logger(__name__)
except Exception:                                    # noqa: BLE001
    import logging
    _log = logging.getLogger("y2038.time_analysis")

from .base import (                       # noqa: F401  (re-exported for callers)
    TimeAnalysis, TimeFieldAnalyser,
    VULNERABLE, POTENTIAL, ROLLOVER_2036, NOT_VULNERABLE, UNKNOWN,
)
from .modbus_time import ModbusTimeAnalyser
from .dnp3_time import DNP3TimeAnalyser
from .s7comm_time import S7commTimeAnalyser
from .bacnet_time import BACnetTimeAnalyser
from .profinet_time import ProfinetTimeAnalyser
from .ntp_time import NtpTimeAnalyser
from .tcpip_time import TcpIpTimeAnalyser
from .mms_time import MmsIec61850TimeAnalyser
from .deep_scan import scan_samples


# Registry: protocol name (as Module 03 reports it) -> analyser instance.
# Add a protocol by writing its <proto>_time.py module and registering it here.
ANALYSERS: Dict[str, TimeFieldAnalyser] = {
    ModbusTimeAnalyser.PROTOCOL:   ModbusTimeAnalyser(),
    DNP3TimeAnalyser.PROTOCOL:     DNP3TimeAnalyser(),
    S7commTimeAnalyser.PROTOCOL:   S7commTimeAnalyser(),
    BACnetTimeAnalyser.PROTOCOL:   BACnetTimeAnalyser(),
    ProfinetTimeAnalyser.PROTOCOL: ProfinetTimeAnalyser(),
    NtpTimeAnalyser.PROTOCOL:      NtpTimeAnalyser(),
    TcpIpTimeAnalyser.PROTOCOL:    TcpIpTimeAnalyser(),
    MmsIec61850TimeAnalyser.PROTOCOL: MmsIec61850TimeAnalyser(),
}


def _augment_with_deep_scan(result: TimeAnalysis, samples: List[bytes],
                            capture_window=None) -> TimeAnalysis:
    """
    Add embedded-timestamp findings from the deep payload scan to a structural
    result, raising the verdict if a 32-bit epoch turns up where the standard
    profile didn't expect one. When capture_window=(lo, hi) is supplied, the
    deep scan only keeps candidates that decode into that capture's own time
    window, which removes coincidental byte patterns.
    """
    hits = scan_samples(samples, capture_window=capture_window)
    if not hits:
        return result

    h64 = [h for h in hits if h["width"] == 64]
    h32 = [h for h in hits if h["width"] == 32]

    if h64:
        h = h64[0]
        result.evidence.append(
            f"Deep scan: a 64-bit value at byte offset {h['offset']} "
            f"({h['endian']}-endian) reads as a present-day millisecond "
            f"timestamp in ~{int(h['fraction'] * 100)}% of sampled packets "
            f"(e.g. {h['date']}). 64-bit, so not 2038-exposed."
        )
        result.confidence = max(result.confidence, 0.8)

    if h32:
        h = h32[0]
        note = " — already at/after the 2038 boundary" if h["beyond_2038"] else ""
        offwin = h.get("off_window")
        result.evidence.append(
            f"Deep scan: a 32-bit value at byte offset {h['offset']} "
            f"({h['endian']}-endian) reads as a present-day Unix-seconds "
            f"timestamp in ~{int(h['fraction'] * 100)}% of sampled packets "
            f"(e.g. {h['date']}{note})."
            + (" NOTE: this decodes OUTSIDE the capture's own time window - the "
               "device clock may be wrong/rolled over, or (less likely, given "
               "the strong agreement) it's a coincidental pattern; verify."
               if offwin else "")
        )
        result.reasoning.append(
            "A deep payload scan found a fixed-offset 32-bit epoch field "
            "embedded in the data, separate from the protocol's standard time "
            "handling. A 32-bit seconds field is the classic Y2038 hazard, so "
            "the verdict is raised to at least POTENTIAL pending confirmation "
            "against the device."
        )
        if result.verdict in (NOT_VULNERABLE, UNKNOWN):
            result.verdict = POTENTIAL
            result.confidence = max(result.confidence, 0.6 if offwin else 0.75)
        result.field_locations.append({
            "offset": h["offset"], "width": h["width"],
            "endian": h["endian"], "unit": h["unit"],
        })

    return result


def analyse_protocol(protocol: str, samples: List[bytes],
                     capture_window=None) -> Optional[TimeAnalysis]:
    """
    Run the time analyser for one protocol over its sampled payloads, then
    deepen it with the cross-packet embedded-timestamp scan.

    Returns None if there's no analyser for that protocol. Never raises - an
    analyser that trips over returns its documented profile instead.
    """
    analyser = ANALYSERS.get(protocol)
    if analyser is None:
        return None
    # Cap the working set: a few hundred payloads is plenty to characterise a
    # protocol's time handling, and it keeps the scan fast on huge captures.
    samples = (samples or [])[:600]
    try:
        result = analyser.analyse(samples)
    except Exception:                              # noqa: BLE001
        _log.exception("analyser for %s raised; dropping its result", protocol)
        return None
    try:
        return _augment_with_deep_scan(result, samples, capture_window)
    except Exception:                              # noqa: BLE001
        _log.exception("deep-scan augmentation failed for %s; returning the "
                       "structural result only", protocol)
        return result


def analyse_raw(samples: List[bytes], capture_window=None) -> Optional[TimeAnalysis]:
    """
    Deep-scan a generic sample of payloads (across all traffic) for an
    embedded timestamp, independent of protocol recognition.

    This is the safety net for the "time analysis shows nothing" case: even
    if no OT protocol was recognised, a timestamp buried in the payload can
    still surface here. When capture_window=(lo, hi) is given, only candidates
    that decode into the capture's own time window are kept, which is what
    separates a real embedded clock from bytes that merely fall in the epoch
    range. Returns a TimeAnalysis tagged "Embedded (deep scan)", or None.
    """
    try:
        hits = scan_samples(samples or [], capture_window=capture_window)
    except Exception:                                # noqa: BLE001
        _log.exception("analyse_raw: deep scan raised; treating as no embedded "
                       "timestamp")
        return None
    if not hits:
        return None

    h32 = [h for h in hits if h["width"] == 32]
    h64 = [h for h in hits if h["width"] == 64]
    reasoning = [
        "This is a structure-agnostic scan of the raw payloads: it looks for "
        "a value at a fixed byte offset that decodes to a present-day "
        "timestamp across many packets, wherever it sits in the data.",
    ]
    evidence = []
    for h in hits[:4]:
        evidence.append(
            f"{h['width']}-bit {h['unit']} at offset {h['offset']} "
            f"({h['endian']}-endian), agreeing across ~{int(h['fraction']*100)}% "
            f"of packets, e.g. {h['date']}"
            + (" — at/after 2038" if h["beyond_2038"] else "")
        )

    if h32:
        h = h32[0]
        off = h.get("off_window")
        reasoning.append(
            "A 32-bit seconds-since-1970 field was found embedded in the "
            "payload. That is the classic Y2038 hazard, so this is flagged as "
            "a potential exposure to trace back to the owning protocol/vendor."
        )
        if off:
            reasoning.append(
                "Its decoded date falls OUTSIDE this capture's own time window. "
                "For a 2038 audit that's still worth flagging - a device with a "
                "wrong or already-rolled-over clock is the point - but confirm "
                "it against the device rather than assuming it's live."
            )
        verdict, width, split, unit = POTENTIAL, 32, "embedded", "seconds"
        rep = "Embedded 32-bit Unix seconds (found by deep payload scan)"
        conf = 0.55 if off else 0.65
    else:
        reasoning.append(
            "Only 64-bit millisecond timestamps were found embedded in the "
            "payload, which are not exposed to the 2038 rollover."
        )
        verdict, width, split, unit = NOT_VULNERABLE, 64, "embedded", "milliseconds"
        rep = "Embedded 64-bit millisecond timestamp (found by deep payload scan)"
        conf = 0.65

    return TimeAnalysis(
        protocol="Embedded (deep scan)", representation=rep,
        bit_width=width, split=split, epoch="1970-01-01 UTC (assumed)",
        unit=unit, verdict=verdict, confidence=conf,
        reasoning=reasoning, evidence=evidence,
        field_locations=([{"offset": h["offset"], "width": h["width"],
                           "endian": h["endian"], "unit": h["unit"]}
                          for h in h32[:1]] if h32 else []),
    )


def analyse_recognised(
    protocols: List[str],
    samples_by_protocol: Dict[str, List[bytes]],
    capture_window=None,
) -> List[TimeAnalysis]:
    """
    Analyse every recognised protocol, in the order given.

    Parameters
    ----------
    protocols : list[str]
        Protocol names recognised by Module 03 (engine.recognised_names()).
    samples_by_protocol : dict[str, list[bytes]]
        Sampled application-layer payloads per protocol
        (engine.protocol_samples()).
    capture_window : tuple[float, float] | None
        (earliest, latest) packet epoch seconds for this capture. Passed to
        the deep scan so embedded-timestamp candidates are validated against
        the capture's own time window.
    """
    out = []
    for name in protocols:
        result = analyse_protocol(
            name, samples_by_protocol.get(name, []), capture_window)
        if result is not None:
            out.append(result)
            _log.info("analysed %s -> %s (%s)",
                      name, result.verdict, result.representation)
        else:
            _log.info("analysed %s -> no analyser / no result", name)
    return out

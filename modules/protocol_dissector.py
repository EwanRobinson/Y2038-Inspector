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
modules/protocol_dissector.py
=============================
Y2038 Inspector - Module 03: Passive OT Protocol Recognition (scored)

What does this module do: it looks at packets that have already been 
captured and works out which TCP/IP-encapsulated OT protocols are 
present, how confident we are, and *why* (the list of differentiators
that fired). It never sends anything - the only output is an in-memory
tally plus the evidence behind it.

A note on speed, because it matters on big captures
----------------------------------------------------
The earlier version pulled the transport layer and payload apart once per
dissector (five times a packet) and again to build the flow key - so the
expensive ``bytes(payload)`` conversion happened six times per packet for
no good reason. Two changes fix that:

  1. We pull everything we need out of the packet exactly once, into a
     small PacketContext, and hand that round to the dissectors.
  2. Once a flow has been positively confirmed (a CRC checked out, a UUID
     matched, etc.) we stop re-running every dissector on the rest of that
     flow's packets and just attribute them to the protocol we already
     identified. Captures are usually dominated by a handful of long
     conversations, so this is where most of the time is saved.

The scoring model itself is unchanged (see
docs/protocol_identification_differentiators.md): a well-known port and a
magic byte are weak priors, and a protocol is only "recognised" once a
confirming check - structural length, CRC, interface UUID, or a connection
setup - has fired AND the score clears RECOGNISE_THRESHOLD.

Author:  Ewan Robionson
Module:  03 - OT Protocol Recognition (passive, scored)
Version: imported from y2038_inspector.VERSION

References (real, and worth keeping to hand):
    [1]  Scapy contrib Modbus layer:
         https://scapy.readthedocs.io/en/latest/api/scapy.contrib.modbus.html
    [3]  Modbus messaging guide (MBAP header):
         https://modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf
    [4]  PROFINET PN-IO over DCE/RPC (UDP/34964); interface-UUID family
         DEA000xx-6C97-11D1-8271-00A02442DF7D.
    [5]  S7comm over TPKT/COTP - ISO-on-TCP, RFC 1006:
         https://datatracker.ietf.org/doc/html/rfc1006
    [6]  DNP3 (IEEE 1815) data-link CRC, polynomial 0x3D65 / reflected
         0xA6BC with a final one's-complement:
         https://en.wikipedia.org/wiki/DNP3
    [7]  BACnet/IP BVLC (ANSI/ASHRAE 135, Annex J), UDP/47808.
    [8]  Scapy layer access (haslayer / pkt[Layer] / bytes(payload)):
         https://scapy.readthedocs.io/en/latest/usage.html#stacking-layers
    [9]  NTPv4 (RFC 5905) - packet format, timestamps, era; UDP/123:
         https://www.rfc-editor.org/rfc/rfc5905
    [10] Internet Protocol, IPv4 (RFC 791):
         https://www.rfc-editor.org/rfc/rfc791
    [11] Transmission Control Protocol (RFC 9293):
         https://www.rfc-editor.org/rfc/rfc9293
    [12] ISO 9506 - Manufacturing Message Specification (MMS).
    [13] IEC 61850-8-1 - MMS mapping / UtcTime (32-bit SecondSinceEpoch):
         https://webstore.iec.ch/publication/6021
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Shared constants come from the launcher; fall back when run standalone.
try:
    from y2038_inspector import TOOL_NAME, VERSION
except ModuleNotFoundError:
    VERSION   = "0.12.8"
    TOOL_NAME = "Y2038 Inspector"


# ---------------------------------------------------------------------------
# Recognition policy
# ---------------------------------------------------------------------------
# HERE to alter the trigger thresholds!! dont forget!

RECOGNISE_THRESHOLD = 0.50   # score needed for "recognised" (plus a confirm)
_SUSPECT_FLOOR      = 0.15   # score needed to bother collecting a sample and
                             # treating a protocol as "suspected" (analysable,
                             # but flagged low-confidence in the results)

# Well-known OT service ports → protocol, used to tell which side of a
# conversation is the device (server) for the asset inventory.
OT_SERVER_PORTS = {
    502:   "Modbus/TCP",
    102:   "S7comm",
    20000: "DNP3/TCP",
    47808: "BACnet/IP",
    34964: "PROFINET/IP",
}

# Weights per evidence tier. The confirming tiers (structural / CRC / UUID /
# setup / native parse) are deliberately heavy; ports and magic bytes are
# only there to nudge the score, never to decide it on their own.
_W_PORT   = 0.20   # T0  well-known port
_W_MAGIC  = 0.15   # T1  fixed magic / version byte
_W_ENUM   = 0.10   # T2  enumerated field within its valid range
_W_MINOR  = 0.05   # T2  minor plausibility field
_W_STRUCT = 0.35   # T3  structural length consistency   (confirming)
_W_CRC    = 0.45   # T4  checksum / CRC validates         (confirming)
_W_UUID   = 0.50   # T5  globally-unique identifier match (confirming)
_W_SETUP  = 0.25   # T6  connection setup / correlation   (confirming)
_W_NATIVE = 0.45   # T6  native Scapy parser accepts PDU  (confirming)


# ---------------------------------------------------------------------------
# Lazy Scapy access
# Importing Scapy is not free, and we want this module to import cleanly even
# when Scapy (or one contrib layer) is missing - so everything is deferred to
# first use and cached. Ref [1], [8].
# ---------------------------------------------------------------------------

_SCAPY_CACHE: dict = {}


def _scapy_layers():
    """Import the Scapy classes we need once, then hand back the cache."""
    if _SCAPY_CACHE:
        return _SCAPY_CACHE

    layers: dict = {
        "IP": None, "IPv6": None, "TCP": None, "UDP": None,
        "ModbusReq": None, "ModbusResp": None,
    }
    try:
        from scapy.layers.inet import IP, TCP, UDP   # type: ignore
        layers["IP"], layers["TCP"], layers["UDP"] = IP, TCP, UDP
    except Exception:                               # noqa: BLE001
        pass
    try:
        from scapy.layers.inet6 import IPv6         # type: ignore
        layers["IPv6"] = IPv6
    except Exception:                               # noqa: BLE001
        pass
    try:
        from scapy.contrib.modbus import (           # type: ignore
            ModbusADURequest, ModbusADUResponse,
        )
        layers["ModbusReq"]  = ModbusADURequest
        layers["ModbusResp"] = ModbusADUResponse
    except Exception:                               # noqa: BLE001
        pass

    _SCAPY_CACHE.update(layers)
    return _SCAPY_CACHE


# ---------------------------------------------------------------------------
# Per-packet context
# ---------------------------------------------------------------------------

@dataclass
class PacketContext:
    """
    Everything the dissectors need from a packet, pulled out exactly once.

    Building this per packet (rather than per dissector) is the main speed
    win: in particular ``bytes(payload)`` is materialised a single time.
    """
    transport: Optional[str] = None     # "TCP" / "UDP" / None
    sport:     Optional[int] = None
    dport:     Optional[int] = None
    payload:   bytes = b""
    has_ip:    bool = False
    ip_src:    Optional[str] = None
    ip_dst:    Optional[str] = None
    flow:      Optional[tuple] = None   # direction-independent 5-tuple key


def _build_context(pkt) -> PacketContext:
    """
    One pass over the packet to fill a PacketContext.

    We touch the IP layer once for addresses, the transport layer once for
    ports + payload, and build a direction-independent flow key so both
    halves of a conversation collapse to the same entry. Ref [8].
    """
    L = _scapy_layers()
    ctx = PacketContext()

    try:
        if L["IP"] is not None and pkt.haslayer(L["IP"]):
            ip = pkt[L["IP"]]
            ctx.ip_src, ctx.ip_dst, ctx.has_ip = str(ip.src), str(ip.dst), True
        elif L["IPv6"] is not None and pkt.haslayer(L["IPv6"]):
            ip = pkt[L["IPv6"]]
            ctx.ip_src, ctx.ip_dst, ctx.has_ip = str(ip.src), str(ip.dst), True
    except Exception:                               # noqa: BLE001
        pass

    try:
        if L["TCP"] is not None and pkt.haslayer(L["TCP"]):
            seg = pkt[L["TCP"]]
            ctx.transport = "TCP"
            ctx.sport, ctx.dport = int(seg.sport), int(seg.dport)
            ctx.payload = bytes(seg.payload)
        elif L["UDP"] is not None and pkt.haslayer(L["UDP"]):
            seg = pkt[L["UDP"]]
            ctx.transport = "UDP"
            ctx.sport, ctx.dport = int(seg.sport), int(seg.dport)
            ctx.payload = bytes(seg.payload)
    except Exception:                               # noqa: BLE001
        pass

    if ctx.has_ip and ctx.transport is not None:
        end_a = (ctx.ip_src, ctx.sport)
        end_b = (ctx.ip_dst, ctx.dport)
        ctx.flow = (ctx.transport, frozenset((end_a, end_b)))

    return ctx


# ---------------------------------------------------------------------------
# DNP3 data-link CRC
# Table-driven so the per-packet cost is trivial. The polynomial is 0x3D65,
# applied reflected (0xA6BC), and the result is one's-complemented before it
# goes on the wire (little-endian). Ref [6].
# Worth double-checking against IEEE 1815 before quoting in the thesis.
# ---------------------------------------------------------------------------

def _build_dnp3_table() -> list:
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if (crc & 1) else (crc >> 1)
        table.append(crc & 0xFFFF)
    return table


_DNP3_TABLE = _build_dnp3_table()


def _dnp3_crc(data: bytes) -> int:
    """CRC over ``data``, returned as the 16-bit value sent on the wire."""
    crc = 0
    for b in data:
        crc = ((crc >> 8) ^ _DNP3_TABLE[(crc ^ b) & 0xFF]) & 0xFFFF
    return (~crc) & 0xFFFF


# ---------------------------------------------------------------------------
# Value-domain constants
# ---------------------------------------------------------------------------

# Public Modbus function codes (request side). Exceptions are FC | 0x80.
_MODBUS_FCS = frozenset({
    1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43,
})

# The constant tail shared by every PROFINET PN-IO interface UUID
# (clock-seq + node of DEA000xx-6C97-11D1-8271-00A02442DF7D). These eight
# bytes are not byte-swapped under NDR, so the same run appears whatever the
# encoding - which makes it a cheap, endian-independent, near-conclusive
# marker. Ref [4].
_PNIO_UUID_TAIL = bytes.fromhex("827100a02442df7d")


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class DissectorResult:
    """One dissector's verdict on one packet."""
    protocol:  str
    score:     float
    signals:   List[str] = field(default_factory=list)
    confirmed: bool = False
    role:      Optional[str] = None     # 'server' / 'client' if obvious


# ---------------------------------------------------------------------------
# Base dissector
# ---------------------------------------------------------------------------

class ProtocolDissector:
    """
    A single passive, scored recogniser. Subclasses fill in NAME/DESCRIPTION/
    HINT and implement evaluate(pkt, ctx), which returns a DissectorResult
    when there's any evidence and None otherwise. It must never raise.
    """

    NAME:        str = "Unknown"
    DESCRIPTION: str = ""
    HINT:        str = ""

    def evaluate(self, pkt, ctx: PacketContext) -> Optional[DissectorResult]:
        raise NotImplementedError                   # pragma: no cover


# ---------------------------------------------------------------------------
# Concrete dissectors
# ---------------------------------------------------------------------------

class ModbusDissector(ProtocolDissector):
    """
    Modbus/TCP. The strong signals are a native Scapy ADU parse and a MBAP
    length that actually matches the bytes on the wire; the port and the
    zero protocol-id are just supporting evidence. Ref [1], [3].
    """

    NAME        = "Modbus/TCP"
    DESCRIPTION = "Modbus over TCP/IP"
    HINT        = "IP · TCP/502"

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        score, signals, confirmed, role = 0.0, [], False, None

        # Native parse is the cheapest strong signal when Scapy bound the
        # contrib layer, so try it first.
        L = _scapy_layers()
        native = False
        try:
            if L["ModbusReq"] is not None and pkt.haslayer(L["ModbusReq"]):
                native = True
                signals.append("Scapy Modbus ADU (request) parsed")
            elif L["ModbusResp"] is not None and pkt.haslayer(L["ModbusResp"]):
                native = True
                signals.append("Scapy Modbus ADU (response) parsed")
        except Exception:                           # noqa: BLE001
            pass

        if not ctx.has_ip and not native:
            return None

        if native:
            score += _W_NATIVE
            confirmed = True

        payload = ctx.payload
        if ctx.transport == "TCP" and 502 in (ctx.sport, ctx.dport):
            score += _W_PORT
            signals.append("TCP/502 (well-known port)")
            role = "server" if ctx.dport == 502 else "client"

        if len(payload) >= 8 and payload[2:4] == b"\x00\x00":
            score += _W_MAGIC
            signals.append("MBAP protocol-id == 0")
            mbap_len = int.from_bytes(payload[4:6], "big")
            if mbap_len == len(payload) - 6:        # the length field has to add up
                score += _W_STRUCT
                confirmed = True
                signals.append(f"MBAP length consistent ({mbap_len} bytes)")
            if payload[6] <= 247:
                score += _W_MINOR
                signals.append(f"unit-id {payload[6]} valid")
            fc = payload[7]
            if fc in _MODBUS_FCS:
                score += _W_ENUM
                signals.append(f"function code 0x{fc:02X} valid")
            elif 0x81 <= fc <= 0xAB:
                score += _W_ENUM
                signals.append(f"function code 0x{fc:02X} (exception response)")

        if score <= 0:
            return None
        return DissectorResult(self.NAME, min(score, 1.0), signals, confirmed, role)


class ProfinetDissector(ProtocolDissector):
    """
    PROFINET/IP (PN-IO acyclic over DCE/RPC). The interface-UUID tail is the
    clincher here - far more telling than the port. Ref [4].
    """

    NAME        = "PROFINET/IP"
    DESCRIPTION = "PROFINET PN-IO acyclic over DCE/RPC (IP)"
    HINT        = "IP · UDP/34964"

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        if not ctx.has_ip:
            return None
        score, signals, confirmed, role = 0.0, [], False, None
        payload = ctx.payload

        if 34964 in (ctx.sport, ctx.dport):
            score += _W_PORT
            signals.append(f"{ctx.transport}/34964 (PN-IO port)")
            role = "server" if ctx.dport == 34964 else "client"

        if ctx.transport == "UDP" and payload[:1] == b"\x04":
            score += _W_MAGIC
            signals.append("DCE/RPC v4 header")
            if len(payload) >= 2 and payload[1] in (0, 1, 2, 3, 4, 5, 6,
                                                    9, 10, 11, 12, 13):
                score += _W_ENUM
                signals.append(f"RPC packet type {payload[1]}")

        if _PNIO_UUID_TAIL in payload:
            score += _W_UUID
            confirmed = True
            signals.append("PN-IO interface UUID present")

        if score <= 0:
            return None
        return DissectorResult(self.NAME, min(score, 1.0), signals, confirmed, role)


class S7commDissector(ProtocolDissector):
    """
    Siemens S7comm over ISO-on-TCP. Either a TPKT length that adds up or a
    COTP connection-setup PDU is enough to confirm; the S7 protocol-id and
    ROSCTR back it up. Ref [5].
    """

    NAME        = "S7comm"
    DESCRIPTION = "Siemens S7comm over TCP/IP (ISO-on-TCP)"
    HINT        = "IP · TCP/102"

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        if not ctx.has_ip or ctx.transport != "TCP":
            return None
        score, signals, confirmed, role = 0.0, [], False, None
        payload = ctx.payload

        if 102 in (ctx.sport, ctx.dport):
            score += _W_PORT
            signals.append("TCP/102 (ISO-on-TCP)")
            role = "server" if ctx.dport == 102 else "client"

        if len(payload) >= 4 and payload[0] == 0x03 and payload[1] == 0x00:
            score += _W_MAGIC
            signals.append("TPKT v3 header")
            tpkt_len = int.from_bytes(payload[2:4], "big")
            if tpkt_len == len(payload):
                # Shared with MMS/IEC 61850 (also ISO-on-TCP), so this adds
                # score but does NOT confirm on its own - only the S7
                # protocol-id below confirms S7.
                score += _W_STRUCT
                signals.append(f"TPKT length consistent ({tpkt_len} bytes)")

            if len(payload) >= 6:
                pdu = payload[5]
                if pdu in (0xE0, 0xD0):             # COTP CR / CC
                    score += _W_SETUP
                    signals.append(
                        "COTP " + ("CR" if pdu == 0xE0 else "CC")
                        + " (connection setup; ISO-on-TCP, shared with MMS)"
                    )
                elif pdu == 0xF0:                   # COTP DT (data)
                    signals.append("COTP DT (data)")
                    if len(payload) >= 8 and payload[7] in (0x32, 0x72):
                        score += _W_MAGIC
                        confirmed = True            # the definitive S7 marker
                        signals.append(f"S7 protocol-id 0x{payload[7]:02X}")
                        if len(payload) >= 9 and payload[8] in (0x01, 0x02,
                                                                0x03, 0x07):
                            score += _W_ENUM
                            signals.append(f"ROSCTR 0x{payload[8]:02X} valid")

        if score <= 0:
            return None
        return DissectorResult(self.NAME, min(score, 1.0), signals, confirmed, role)


class DNP3Dissector(ProtocolDissector):
    """
    DNP3/TCP. The data-link header carries its own CRC, so validating it is
    about as close to certain as passive recognition gets. Ref [6].
    """

    NAME        = "DNP3/TCP"
    DESCRIPTION = "DNP3 (IEEE 1815) over TCP/IP"
    HINT        = "IP · TCP/20000"

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        if not ctx.has_ip or ctx.transport != "TCP":
            return None
        score, signals, confirmed, role = 0.0, [], False, None
        payload = ctx.payload

        if 20000 in (ctx.sport, ctx.dport):
            score += _W_PORT
            signals.append("TCP/20000")
            role = "server" if ctx.dport == 20000 else "client"

        if len(payload) >= 2 and payload[0] == 0x05 and payload[1] == 0x64:
            score += _W_MAGIC
            signals.append("DNP3 start bytes 0x05 0x64")
            if len(payload) >= 3 and 5 <= payload[2] <= 255:
                score += _W_ENUM
                signals.append(f"link length {payload[2]} valid")
            if len(payload) >= 10:
                if _dnp3_crc(payload[0:8]) == int.from_bytes(payload[8:10], "little"):
                    score += _W_CRC
                    confirmed = True
                    signals.append("link-header CRC valid")
                else:
                    signals.append("link-header CRC mismatch")

        if score <= 0:
            return None
        return DissectorResult(self.NAME, min(score, 1.0), signals, confirmed, role)


class BACnetDissector(ProtocolDissector):
    """
    BACnet/IP. The BVLC length should equal the UDP payload length, and the
    NPDU version that follows should be 1 - between them that's a solid
    confirmation even on an odd port. Ref [7].
    """

    NAME        = "BACnet/IP"
    DESCRIPTION = "BACnet/IP (BVLC) over UDP/IP"
    HINT        = "IP · UDP/47808"

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        if not ctx.has_ip or ctx.transport != "UDP":
            return None
        score, signals, confirmed, role = 0.0, [], False, None
        payload = ctx.payload

        if 47808 in (ctx.sport, ctx.dport):
            score += _W_PORT
            signals.append("UDP/47808 (BACnet/IP)")
            role = "server" if ctx.dport == 47808 else "client"

        if len(payload) >= 4 and payload[0] == 0x81:
            score += _W_MAGIC
            signals.append("BVLC type 0x81 (BACnet/IP)")
            func = payload[1]
            if func <= 0x0B:
                score += _W_ENUM
                signals.append(f"BVLC function 0x{func:02X}")
            blen = int.from_bytes(payload[2:4], "big")
            if blen == len(payload):
                score += _W_STRUCT
                confirmed = True
                signals.append(f"BVLC length consistent ({blen} bytes)")
            # Forwarded-NPDU (func 0x04) carries a 6-byte B/IP address first,
            # so the NPDU version sits further in.
            npdu_off = 10 if func == 0x04 else 4
            if len(payload) > npdu_off and payload[npdu_off] == 0x01:
                score += _W_MAGIC
                signals.append("NPDU version 1")

        if score <= 0:
            return None
        return DissectorResult(self.NAME, min(score, 1.0), signals, confirmed, role)


class NtpDissector(ProtocolDissector):
    """
    NTP / SNTP over UDP/123. The first byte's version (1-4) and mode (1-5)
    plus a stratum of 0-16 is a tight header signature, and the 32-bit
    seconds-since-1900 transmit timestamp decoding to a recent date confirms
    it even on an odd port. NTP is time-bearing, so recognising it lets the
    Module 05 NTP analyser flag the 2036 era rollover. Ref [9].
    """

    NAME        = "NTP"
    DESCRIPTION = "NTP / SNTP time synchronisation over UDP/IP"
    HINT        = "IP · UDP/123"

    # A recent NTP seconds-since-1900 value sits roughly in 2008 .. era-0 end.
    _NTP_SEC_LO = 3_400_000_000
    _NTP_SEC_HI = (1 << 32) - 1

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        if not ctx.has_ip or ctx.transport != "UDP":
            return None
        score, signals, confirmed, role = 0.0, [], False, None
        payload = ctx.payload

        on_port = 123 in (ctx.sport, ctx.dport)
        if on_port:
            score += _W_PORT
            signals.append("UDP/123 (NTP)")
            role = "server" if ctx.sport == 123 else "client"

        if len(payload) >= 48:
            vn, mode = (payload[0] >> 3) & 0x7, payload[0] & 0x7
            if 1 <= vn <= 4 and 1 <= mode <= 5:
                score += _W_ENUM
                signals.append(f"NTP v{vn} mode {mode}")
                if payload[1] <= 16:                      # stratum 0-16
                    score += _W_MINOR
                    signals.append(f"stratum {payload[1]}")
                # Transmit timestamp (offset 40): 32-bit seconds since 1900.
                txsec = int.from_bytes(payload[40:44], "big")
                ts_ok = (txsec == 0) or (self._NTP_SEC_LO <= txsec <= self._NTP_SEC_HI)
                if on_port or ts_ok:
                    score += _W_STRUCT
                    confirmed = True
                    signals.append("NTP header/timestamp consistent")

        if score <= 0:
            return None
        return DissectorResult(self.NAME, min(score, 1.0), signals, confirmed, role)


class TcpIpDissector(ProtocolDissector):
    # Catch-all for ordinary TCP/IP (or UDP/IP) traffic that no OT dissector
    # claimed. It sits at the recognition floor on purpose, so any genuine OT
    # protocol on the same flow outranks it and the engine only falls back to
    # "TCP/IP" for flows nothing else recognised (see observe(): the first
    # qualifying dissector locks the flow, and the OT dissectors are
    # registered ahead of this one). Recognising it lets the Module 05 TCP/IP
    # analyser scan that otherwise-ignored traffic for embedded epoch
    # timestamps that could carry the same 2038/2036 rollover exposure.
    # Refs: [10] IPv4 (RFC 791), [11] TCP (RFC 9293).

    NAME        = "TCP/IP"
    DESCRIPTION = "Generic TCP/IP or UDP/IP traffic (fallback layer)"
    HINT        = "IP · TCP/UDP"

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        # Only IP-borne TCP/UDP with actual application bytes is worth
        # scanning; bare ACKs and non-IP frames are skipped.
        if not ctx.has_ip or ctx.transport not in ("TCP", "UDP"):
            return None
        if not ctx.payload:
            return None
        # Floor score + confirmed, so it can lock a flow ONLY when no OT
        # dissector already did.
        return DissectorResult(
            self.NAME, RECOGNISE_THRESHOLD,
            ["generic TCP/IP payload (fallback)"], True, None)


class MmsIec61850Dissector(ProtocolDissector):
    # MMS (ISO 9506) as used by IEC 61850-8-1, over ISO-on-TCP (TPKT + COTP)
    # on TCP/102 - the SAME port and lower stack as Siemens S7comm, which is
    # why the two get confused. The distinguisher is the application PDU on a
    # COTP DT (data) packet: S7comm starts with protocol-id 0x32/0x72, whereas
    # MMS carries the OSI upper layers (ISO 8327 session, ISO 8823
    # presentation, ACSE) and then a BER-encoded MMS PDU - never 0x32. We look
    # for the session SPDU codes and/or the presentation/MMS BER tags.
    # Refs: [12] ISO 9506 MMS; [13] IEC 61850-8-1 (MMS mapping, UtcTime).

    NAME        = "MMS/IEC61850"
    DESCRIPTION = "MMS / IEC 61850-8-1 over ISO-on-TCP (TCP/102)"
    HINT        = "IP · TCP/102 (not S7)"

    # ISO 8327 session SPDU identifiers seen at the start of MMS user data.
    _SESSION_SPDU = {0x01, 0x0D, 0x0E, 0x0F, 0x19, 0x25, 0x40}

    def evaluate(self, pkt, ctx) -> Optional[DissectorResult]:
        if not ctx.has_ip or ctx.transport != "TCP":
            return None
        payload = ctx.payload
        if len(payload) < 8 or payload[0] != 0x03 or payload[1] != 0x00:
            return None                              # not TPKT

        score, signals, confirmed, role = 0.0, [], False, None
        if 102 in (ctx.sport, ctx.dport):
            score += _W_PORT
            signals.append("TCP/102 (ISO-on-TCP)")
            role = "server" if ctx.dport == 102 else "client"

        score += _W_MAGIC
        signals.append("TPKT v3 header")

        pdu = payload[5]
        if pdu in (0xE0, 0xD0):
            # Connection setup is identical for S7 and MMS - note it, but don't
            # confirm on it (a data packet decides which protocol it is).
            score += _W_MINOR
            signals.append("COTP setup (ISO-on-TCP; shared with S7)")
        elif pdu == 0xF0 and len(payload) >= 8:       # COTP DT (data)
            app = payload[7:]
            if app[:1] in (b"\x32", b"\x72"):
                return None                           # this is S7comm, not MMS
            if app and app[0] in self._SESSION_SPDU:
                score += _W_STRUCT
                confirmed = True
                signals.append(f"OSI session SPDU 0x{app[0]:02X} (MMS user data)")
            # Presentation CP-type tag 0x61, or an MMS confirmed/unconfirmed
            # PDU BER tag (context [0]/[1]/[3] = 0xA0/0xA1/0xA3), nearby.
            head = app[:32]
            if b"\x61" in head:
                score += _W_ENUM
                signals.append("ISO 8823 presentation tag (0x61)")
            if any(t in head for t in (b"\xa0", b"\xa1", b"\xa3")):
                score += _W_ENUM
                confirmed = True
                signals.append("MMS PDU BER tag (confirmed/unconfirmed)")

        if score <= 0:
            return None
        return DissectorResult(self.NAME, min(score, 1.0), signals, confirmed, role)


# ---------------------------------------------------------------------------
# Registry - add a protocol by appending its dissector here, nothing else.
# TCP/IP is deliberately LAST: it's the fallback, so every OT dissector gets
# first refusal on a flow.
# ---------------------------------------------------------------------------

DISSECTORS: List[ProtocolDissector] = [
    ModbusDissector(),
    ProfinetDissector(),
    S7commDissector(),
    MmsIec61850Dissector(),
    DNP3Dissector(),
    BACnetDissector(),
    NtpDissector(),
    TcpIpDissector(),
]


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class ProtocolEngine:
    """
    Folds per-packet evidence into a per-protocol tally and, as a useful
    by-product, an IP-conversation tally that the network-map module turns
    into a diagram.

    observe() returns the OT protocol name attributed to the packet (once
    its flow is confirmed) or None - the file loader uses that to relabel
    the viewer's Protocol column.
    """

    def __init__(self, sample_percent: float = 5.0) -> None:
        self.total_packets: int = 0

        self._agg: Dict[str, dict] = {
            d.NAME: {"packets": 0, "best": 0.0, "confirmed": False,
                     "signals": [], "flows": set()}
            for d in DISSECTORS
        }
        self._flow_best:      Dict[tuple, Tuple[str, float]] = {}
        self._flow_confirmed: Dict[tuple, str] = {}
        # IP conversations, keyed by {endpoints} + transport so direction
        # doesn't matter. Ref [8].
        self._conv: Dict[tuple, dict] = {}

        # ---- Time-field sampling (feeds Module 05) -----------------------
        # Instead of a fixed handful, we sample a *percentage* of each
        # protocol's packets. We don't know the total up front, so we sample
        # as we stream: keep one payload in every `stride`, where stride is
        # 100/percent. 100% keeps everything; 10% keeps one in ten; 0% keeps
        # nothing. A hard ceiling per protocol stops a huge capture at a high
        # percentage from eating all of memory.
        self.sample_percent = max(0.0, min(100.0, float(sample_percent)))
        if self.sample_percent <= 0:
            self._sample_stride = 0          # collect nothing
        elif self.sample_percent >= 100:
            self._sample_stride = 1          # collect everything
        else:
            self._sample_stride = max(1, round(100.0 / self.sample_percent))
        self._SAMPLE_HARD_CAP = 50_000       # safety net, per protocol
        self._samples:      Dict[str, list] = {d.NAME: [] for d in DISSECTORS}
        self._sample_seen:  Dict[str, int]  = {d.NAME: 0 for d in DISSECTORS}

        # ---- Raw sample (feeds the structure-agnostic deep scan) ---------
        # A protocol-blind sample of payloads, so the deep scan can find an
        # embedded timestamp even when no OT protocol was recognised.
        self._RAW_CAP = 4_000
        self._raw_samples: list = []
        self._raw_seen = 0

        # ---- Host inventory (feeds Module 06: asset inventory) -----------
        # Light per-host facts gathered as we stream: which well-known ports
        # each host serves vs. uses, who it talks to, which OT protocols it
        # speaks, and a few payloads for identifier/string extraction later.
        self._hosts: Dict[str, dict] = {}
        self._host_samples: Dict[str, list] = {}

    def _collect_raw_sample(self, ctx: PacketContext) -> None:
        """Keep a protocol-blind payload sample under the same sample rate."""
        if not ctx.payload or self._sample_stride == 0:
            return
        seen = self._raw_seen
        self._raw_seen += 1
        if len(self._raw_samples) >= self._RAW_CAP:
            return
        if seen % self._sample_stride == 0:
            self._raw_samples.append(ctx.payload)

    @staticmethod
    def _server_of(ctx: PacketContext):
        """
        Return (server_ip, server_port, client_ip) for a packet, or
        (None, None, None) if neither side owns a well-known/OT port.

        The server is the side holding a well-known port (< 1024) or one of
        the OT service ports; the other side is the client.
        """
        sp, dp = ctx.sport, ctx.dport
        if dp is not None and (dp in OT_SERVER_PORTS or dp < 1024):
            return ctx.ip_dst, dp, ctx.ip_src
        if sp is not None and (sp in OT_SERVER_PORTS or sp < 1024):
            return ctx.ip_src, sp, ctx.ip_dst
        return None, None, None

    def _note_hosts(self, ctx: PacketContext) -> None:
        """Update the per-host inventory from one packet (cheap, every packet)."""
        src, dst = ctx.ip_src, ctx.ip_dst
        for ip in (src, dst):
            h = self._hosts.get(ip)
            if h is None:
                h = {"served": set(), "used": set(), "protocols": set(),
                     "peers": set(), "packets": 0}
                self._hosts[ip] = h
            h["packets"] += 1
        self._hosts[src]["peers"].add(dst)
        self._hosts[dst]["peers"].add(src)

        server, port, client = self._server_of(ctx)
        if server is not None and port is not None:
            self._hosts[server]["served"].add(port)
            if client is not None:
                self._hosts[client]["used"].add(port)

    def _collect_sample(self, name: str, ctx: PacketContext) -> None:
        """
        Keep this payload if it's the next one due under the sample rate.

        Counts every attributable payload for ``name`` and keeps one in every
        ``stride`` (the first, then every stride-th after), up to the hard cap.
        """
        if not ctx.payload or self._sample_stride == 0:
            return
        seen = self._sample_seen.get(name, 0)
        self._sample_seen[name] = seen + 1
        bucket = self._samples.get(name)
        if bucket is None or len(bucket) >= self._SAMPLE_HARD_CAP:
            return
        if seen % self._sample_stride == 0:
            bucket.append(ctx.payload)

    # -- conversation bookkeeping (cheap, runs every packet) ---------------

    def _tally_conversation(self, ctx: PacketContext) -> None:
        if not (ctx.has_ip and ctx.ip_src and ctx.ip_dst):
            return
        key = (frozenset((ctx.ip_src, ctx.ip_dst)), ctx.transport)
        conv = self._conv.get(key)
        if conv is None:
            conv = {
                "endpoints": sorted({ctx.ip_src, ctx.ip_dst}),
                "transport": ctx.transport,
                "packets": 0, "dports": set(), "protocols": set(),
            }
            self._conv[key] = conv
        conv["packets"] += 1
        if ctx.dport is not None:
            conv["dports"].add(ctx.dport)

    def _tag_conversation(self, ctx: PacketContext, protocol: str) -> None:
        if not (ctx.has_ip and ctx.ip_src and ctx.ip_dst):
            return
        conv = self._conv.get((frozenset((ctx.ip_src, ctx.ip_dst)), ctx.transport))
        if conv is not None:
            conv["protocols"].add(protocol)

        # Attach the protocol (and a few payloads) to the server host, for the
        # asset inventory's identifier/string extraction later.
        server, _port, _client = self._server_of(ctx)
        if server is None:
            server = ctx.ip_dst            # fall back to the destination
        host = self._hosts.get(server)
        if host is not None:
            host["protocols"].add(protocol)
            bucket = self._host_samples.setdefault(server, [])
            if ctx.payload and len(bucket) < 12:
                bucket.append((protocol, ctx.payload))

    # -- main entry point --------------------------------------------------

    def observe(self, pkt) -> Optional[str]:
        """Inspect one packet; return the attributed OT protocol, or None."""
        self.total_packets += 1
        ctx = _build_context(pkt)
        self._tally_conversation(ctx)
        self._note_hosts(ctx)
        self._collect_raw_sample(ctx)
        flow = ctx.flow

        # Fast path: this flow is already nailed down, so don't bother
        # re-running every dissector - just count the packet and move on.
        if flow is not None:
            already = self._flow_confirmed.get(flow)
            if already is not None:
                agg = self._agg[already]
                agg["packets"] += 1
                agg["flows"].add(flow)
                self._tag_conversation(ctx, already)
                self._collect_sample(already, ctx)
                return already

        best_name: Optional[str] = None
        best_score = 0.0
        for dissector in DISSECTORS:
            try:
                res = dissector.evaluate(pkt, ctx)
            except Exception:                       # noqa: BLE001
                res = None
            if res is None or res.score <= 0:
                continue

            agg = self._agg[res.protocol]
            agg["packets"] += 1
            if res.score > agg["best"]:
                agg["best"] = res.score
                agg["signals"] = list(res.signals)
            if res.confirmed:
                agg["confirmed"] = True

            # Collect a payload sample for ANY dissector that scored above the
            # suspicion floor - not only the flow winner. That way a merely
            # suspected protocol (weak score, lost the flow to a stronger or
            # catch-all match) still has payloads to analyse; the GUI flags
            # those results as low-confidence rather than hiding them.
            if res.score >= _SUSPECT_FLOOR:
                self._collect_sample(res.protocol, ctx)

            if flow is not None:
                agg["flows"].add(flow)
                prev = self._flow_best.get(flow)
                if prev is None or res.score > prev[1]:
                    self._flow_best[flow] = (res.protocol, res.score)
                # The first confirmed, above-threshold hit locks the flow in.
                # "First" matters: a low-scoring catch-all (TCP/IP) registered
                # after the OT dissectors must not overwrite a real OT lock, so
                # we only lock a flow that isn't already claimed.
                if (res.confirmed and res.score >= RECOGNISE_THRESHOLD
                        and flow not in self._flow_confirmed):
                    self._flow_confirmed[flow] = res.protocol
                    self._tag_conversation(ctx, res.protocol)
            if res.score > best_score:
                best_score, best_name = res.score, res.protocol

        if flow is not None and flow in self._flow_confirmed:
            return self._flow_confirmed[flow]
        return None

    def reset(self) -> None:
        """Wipe everything - used by File > Close. Keeps the sample rate."""
        self.__init__(self.sample_percent)

    # -- reporting ---------------------------------------------------------

    def summary(self) -> List[dict]:
        """Per-protocol report, in registry order. See module docstring."""
        out = []
        for dissector in DISSECTORS:
            agg = self._agg[dissector.NAME]
            recognised = agg["confirmed"] and agg["best"] >= RECOGNISE_THRESHOLD
            status = ("recognised" if recognised
                      else "suspected" if agg["packets"] > 0
                      else "absent")
            out.append({
                "name":        dissector.NAME,
                "description": dissector.DESCRIPTION,
                "hint":        dissector.HINT,
                "packets":     agg["packets"],
                "flows":       len(agg["flows"]),
                "score":       round(agg["best"], 2),
                "confirmed":   agg["confirmed"],
                "signals":     agg["signals"],
                "status":      status,
                "detected":    recognised,    # kept for back-compatibility
            })
        return out

    def recognised_names(self) -> List[str]:
        """Names of protocols that crossed the recognition threshold."""
        return [r["name"] for r in self.summary() if r["status"] == "recognised"]

    def analysable_names(self) -> List[str]:
        """
        Names worth running the time analysis on: anything seen at all -
        recognised OR merely suspected - as long as we managed to collect a
        payload sample for it. Low-confidence ones are still analysed (and the
        GUI flags them), so a weak or brief match isn't silently dropped.
        """
        have_samples = {k for k, v in self._samples.items() if v}
        return [r["name"] for r in self.summary()
                if r["packets"] > 0 and r["name"] in have_samples]

    def is_recognised(self, name: str) -> bool:
        """True if `name` crossed the recognition threshold (confirmed + score)."""
        agg = self._agg.get(name)
        return bool(agg and agg["confirmed"] and agg["best"] >= RECOGNISE_THRESHOLD)

    def protocol_samples(self) -> Dict[str, list]:
        """
        Application-layer payload samples per protocol, for Module 05's
        time-field analysis. Only protocols with at least one sample appear.
        """
        return {k: list(v) for k, v in self._samples.items() if v}

    def raw_samples(self) -> list:
        """Protocol-blind payload sample for the structure-agnostic deep scan."""
        return list(self._raw_samples)

    def host_inventory(self) -> Dict[str, dict]:
        """
        Per-host facts for Module 06 (asset inventory): served/used ports,
        peers, recognised protocols, packet counts, and a few payloads for
        identifier/string extraction. Serialisable (sets → sorted lists).
        """
        out: Dict[str, dict] = {}
        for ip, h in self._hosts.items():
            if ip is None:
                continue
            out[ip] = {
                "served":    sorted(h["served"]),
                "used":      sorted(h["used"]),
                "protocols": sorted(h["protocols"]),
                "peers":     sorted(p for p in h["peers"] if p),
                "packets":   h["packets"],
                "samples":   list(self._host_samples.get(ip, [])),
            }
        return out

    def conversation_tally(self) -> List[dict]:
        """
        Serialisable IP-conversation list for the network map: each entry is
        a pair of endpoints with the transport, the destination ports seen,
        any recognised protocols, and a packet count.
        """
        out = []
        for conv in self._conv.values():
            eps = conv["endpoints"]
            out.append({
                "a":         eps[0],
                "b":         eps[1] if len(eps) > 1 else eps[0],
                "transport": conv["transport"],
                "packets":   conv["packets"],
                "dports":    sorted(conv["dports"]),
                "protocols": sorted(conv["protocols"]),
            })
        return out


# ---------------------------------------------------------------------------
# Whole-file scan (used by the CLI report)
# ---------------------------------------------------------------------------

def scan_file(file_path: str, limit: Optional[int] = None) -> ProtocolEngine:
    """Stream a capture through a fresh engine and hand it back. Ref [8]."""
    engine = ProtocolEngine()
    try:
        from scapy.utils import PcapReader           # type: ignore
        with PcapReader(file_path) as reader:
            for seq, pkt in enumerate(reader, start=1):
                engine.observe(pkt)
                if limit is not None and seq >= limit:
                    break
    except ImportError:
        pass
    except Exception:                               # noqa: BLE001
        pass
    return engine


def scan_file_cli(file_path: str) -> None:
    """Print the scored recognition report to stdout (CLI mode)."""
    print("\n[Module 03 - OT Protocol Recognition (passive, scored)]\n")
    engine = scan_file(file_path)
    rows = engine.summary()
    width = max(len(r["name"]) for r in rows)

    for r in rows:
        tag = {"recognised": "[RECOGNISED]",
               "suspected":  "[ suspected ]",
               "absent":     "[     --    ]"}[r["status"]]
        print(f"  {tag}  {r['name']:<{width}}  score {r['score']:.2f}  "
              f"({r['hint']})  packets {r['packets']:,}  flows {r['flows']:,}")
        if r["status"] != "absent":
            for sig in r["signals"]:
                print(f"                 \u21b3 {sig}")

    print()
    recognised = engine.recognised_names()
    if recognised:
        print(f"  Summary: recognised OT protocol(s): {', '.join(recognised)}")
    else:
        print("  Summary: no OT protocol crossed the recognition threshold.")
    print(f"  Packets inspected: {engine.total_packets:,}")
    print(f"  Recognition threshold: {RECOGNISE_THRESHOLD:.2f} "
          f"(plus a confirming structural/CRC/UUID/correlation check)\n")

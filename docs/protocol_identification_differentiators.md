# OT Protocol Identification Differentiators

**Y2038 Inspector — Module 03 design reference**
Version 0.12.8 · passive PCAP analysis · Ewan Robinson

This document catalogues the signals that can be used to identify the in-scope OT
protocols inside a capture, **beyond the transport port number**. It is intended
to move Module 03 from "port + one magic byte" recognition toward a layered,
structurally-validated, confidence-scored evaluation.

---

## 1. Why port number alone is insufficient

The current dissectors lean on the well-known port (502, 102, 20000, 47808,
34964) plus a single signature byte. That is a reasonable *prior*, but on its own
it produces both false positives and false negatives:

- **Non-standard ports.** Engineers remap services constantly: a Modbus gateway
  on 1502, S7 on 1102, a DNP3 outstation behind a NAT on an ephemeral port. A
  port-only rule misses all of these (false negatives).
- **Port reuse / coincidence.** Any TCP stream can happen to use 502 as an
  ephemeral source port; unrelated UDP traffic can land on 47808. The first
  bytes may coincidentally match a one-byte signature (false positives).
- **Ephemeral vs service port.** Only one endpoint owns the service port; the
  other uses an ephemeral port. A rule that checks "502 in (sport, dport)" is
  already doing the right thing, but it tells you nothing about *which* side is
  the server, which matters for correlation.
- **Tunnelling / encapsulation.** 802.1Q VLAN tags, Q-in-Q, MPLS, GRE and ERSPAN
  shift offsets; a rule reading "payload[7]" can read the wrong byte if it has
  not descended past the encapsulation.
- **Encryption.** Modbus/TCP Security (TLS, 802), OPC UA, and BACnet/SC carry the
  same semantics over TLS — no cleartext signature survives.

The fix is not to abandon the port, but to treat it as **one weighted signal**
among many, and to **confirm** with structural and value-domain checks that are
expensive to satisfy by chance.

---

## 2. A taxonomy of identification signals

Signals fall into tiers by how hard they are to satisfy accidentally. Higher
tiers should dominate the confidence score.

| Tier | Signal class | Why it is strong / weak | Example |
|------|--------------|-------------------------|---------|
| T0 | Transport port | Convention only; trivially changed or coincidental | TCP/502 |
| T1 | Fixed magic / version byte | 1–2 bytes; weak alone, strong combined | DNP3 `05 64`; BVLC `81`; RPC ver `04` |
| T2 | Enumerated field in valid range | Constrains the value domain | S7 ROSCTR ∈ {01,02,03,07} |
| T3 | **Structural length consistency** | Internal length field must equal observed bytes | MBAP length == payload − 6 |
| T4 | **Checksum / CRC validation** | Cryptographically unlikely to pass by chance | DNP3 block CRCs (poly 0x3D65) |
| T5 | Globally-unique identifier match | Effectively conclusive | PROFINET PN-IO RPC **interface UUID** |
| T6 | **Stateful / bidirectional correlation** | Confirms across a flow, not one packet | request/response ID echo; COTP CR→CC |
| C  | Contextual / companion signals | Raises prior, never decisive alone | LLDP+PTP+DCP near PROFINET; broadcasts |
| N  | Negative signatures | Rules a protocol *out* | printable-ASCII / HTTP; high entropy = encrypted |

**Design rule:** a positive identification should require at least one of
T3/T4/T5/T6 (a check that is expensive to satisfy by chance), with T0–T2 acting
as cheap pre-filters and tie-breakers.

---

## 3. Cross-cutting techniques (apply to every protocol)

### 3.1 Structural length validation (T3)
Every one of these protocols carries an explicit length field. Verifying that it
equals the actual bytes remaining is the single highest-value upgrade over the
current code, and it is cheap:

- Modbus MBAP `Length` == (UDP/TCP payload length − 6).
- TPKT `Length` (bytes 2–3) == full TPKT PDU length on the segment.
- BVLC `Length` == UDP payload length.
- DNP3 link `Length` covers control+addresses+data (value 5–255), and the framed
  data-block layout (16-byte blocks + CRC) must tile exactly.

A coincidental byte match will almost never also satisfy the length arithmetic.

### 3.2 Checksum / CRC validation (T4)
Where a protocol checksums its own framing, recomputing it is close to
conclusive. **DNP3** is the standout: the data-link header has its own 2-byte CRC
and every subsequent 16-byte data block ends in a CRC, all using the DNP3
polynomial 0x3D65. A capture that passes these CRCs is DNP3 with negligible false
positive probability — no port needed.

### 3.3 Stateful flow attribution (T6)
Classify the **flow** (5-tuple, both directions), not each packet in isolation:

1. Reassemble the TCP stream (or group UDP by 5-tuple).
2. Identify the flow from its strongest packet — typically the connection setup
   (COTP CR/CC for S7; first valid MBAP; DNP3 reset-link; RPC bind/connect).
3. Attribute **all** packets in that flow to the identified protocol, including
   ones whose individual bytes are ambiguous (keep-alives, fragments, TCP
   segments that split a PDU across packet boundaries).

This fixes a structural weakness of per-packet matching: a single Modbus
response spread across two TCP segments has no MBAP header in the second segment,
yet it is unambiguously Modbus by flow.

### 3.4 Bidirectional request/response correlation (T6)
- **Modbus:** the response echoes the **Transaction ID** and **Unit ID**; the
  response function code equals the request FC, or the request FC `| 0x80` for an
  exception. Seeing a matched pair is far stronger than one packet.
- **S7comm:** the **PDU reference** is echoed in the ack; ROSCTR transitions
  Job(01) → Ack_Data(03).
- **DNP3:** application **sequence numbers** pair request/response; responses set
  function 129/130 and carry IIN bits.
- **BACnet:** confirmed-request **Invoke ID** is echoed by the ComplexACK/Error.

### 3.5 Endpoint / role inference
Within a flow, the endpoint owning the service port is the server/outstation/
device. Recording role (client vs server) stabilises later analysis and helps
differntiate when two OT protocols share a host.

### 3.6 Addressing & broadcast/multicast patterns (Context)
- **BACnet** relies on broadcasts: Who-Is / I-Am as `Original-Broadcast-NPDU`
  (BVLC 0x0B) to the subnet broadcast on 47808 — a strong contextual tell.
- **PROFINET DCP** (raw-Ethernet variant) uses multicast MAC `01:0E:CF:00:00:00`.
- **PROFINET** networks almost always show **LLDP**, **PTP/IEEE-1588**, and **DCP**
  alongside the cyclic/acyclic traffic — companion protocols that raise the prior.

### 3.7 Negative signatures (rule-out)
- Printable-ASCII / CRLF-delimited payloads, HTTP verbs, TLS record headers
  (`16 03 0x`) → not cleartext OT; suppress OT matches.
- **Payload entropy:** a near-uniform byte histogram (Shannon entropy ≈ 8 bits/
  byte) indicates compression/encryption — exclude cleartext-protocol matches.

### 3.8 Heuristic "try-parse" (DPI)
The most reliable identification is: attempt a full dissection with the real
parser and accept only if it consumes the PDU cleanly to the declared length
with all enumerations in range. This is exactly how Wireshark's *heuristic
dissectors* and Zeek/Spicy analysers work. Scapy's native layers
(`scapy.contrib.modbus`, the `pnio`/`dce_rpc` layers) can be used this way:
parse, then assert structural validity rather than trusting the port.

### 3.9 Encapsulation hygiene
Before reading any offset, descend through `Dot1Q` (VLAN), Q-in-Q, MPLS, GRE and
PPPoE. Scapy's `haslayer`/`getlayer` handle this if you query by layer rather
than slicing raw bytes at a fixed offset.

---

## 4. Per-protocol differentiator catalogue

For each protocol: the transport prior (T0), the in-payload signals (T1–T5), the
stateful signals (T6), context (C), and a recommended **minimal high-confidence
rule** combining them.

### 4.1 Modbus/TCP

| Signal | Tier | Detail |
|--------|------|--------|
| TCP/502 | T0 | Service port; ephemeral on the other side |
| MBAP Protocol ID == `00 00` | T1 | Bytes 2–3 of payload; must be zero |
| MBAP Length consistency | **T3** | `Length` (bytes 4–5) == payload_len − 6 |
| Unit ID plausibility | T2 | byte 6; 0–247 (248–255 reserved) |
| Function code in valid set | T2 | byte 7; public FCs 1–43; exception = FC \| 0x80 (0x81–0xAB) |
| Byte-count / quantity fields | T3 | e.g. read-response byte count == data length |
| Transaction ID echo | **T6** | response echoes request Transaction ID + Unit ID |
| FC pairing | T6 | response FC == request FC, or exception (FC\|0x80) |
| Native parse | T6 | `scapy.contrib.modbus` ADU parses cleanly |

**Minimal high-confidence rule:** Protocol ID == 0 **and** MBAP length matches the
payload **and** function code ∈ valid set. Port is a prior, not a requirement.

### 4.2 S7comm / S7comm-plus (ISO-on-TCP, TCP/102)

| Signal | Tier | Detail |
|--------|------|--------|
| TCP/102 | T0 | Service port |
| TPKT version `03`, reserved `00` | T1 | bytes 0–1 |
| TPKT Length consistency | **T3** | bytes 2–3 == TPKT PDU length |
| COTP PDU type | T2 | CR `E0`, CC `D0`, DT `F0`; **CR/CC on 102 is itself a strong S7 setup tell** |
| S7 Protocol ID `32` (S7comm) / `72` (S7comm-plus) | T1 | first byte after COTP (offset 7 for DT PDUs) |
| ROSCTR in {`01` Job, `02` Ack, `03` Ack_Data, `07` Userdata} | T2 | constrains message class |
| Reserved field == `00 00` | T2 | redundancy field |
| Parameter/Data length consistency | **T3** | param_len + data_len fit the PDU |
| PDU reference echo | **T6** | response echoes request reference |
| Setup-comm / Read-Var / Write-Var function | T2 | param function `F0`/`04`/`05` |

**Minimal high-confidence rule:** valid TPKT (length-consistent) **and** a COTP
CR/CC/DT **and** (S7 protocol id `32`/`72` for DT, or a clean CR/CC handshake).

### 4.3 DNP3/TCP (IEEE 1815, TCP/20000)

| Signal | Tier | Detail |
|--------|------|--------|
| TCP/20000 | T0 | Service port |
| Link start bytes `05 64` | T1 | bytes 0–1 |
| Link Length field | T3 | byte 2; 5–255; counts control+addr+user data |
| **Link header CRC** | **T4** | 2-byte CRC over first 8 bytes (poly 0x3D65) |
| **Data-block CRCs** | **T4** | each 16-byte block + 2-byte CRC tiles exactly |
| Control field bits | T2 | DIR/PRM/FCB/FCV + link function code |
| Dest/Src addresses (LE) | C/T6 | consistent within a flow; 0xFFFF/0xFFFD/0xFFFE special |
| App function code | T2 | 0 confirm,1 read,2 write…; responses 129/130 |
| IIN bits (responses) | T2 | Internal Indications field present in 129/130 |
| App sequence pairing | T6 | request/response sequence correlation |

**Minimal high-confidence rule:** `05 64` start **and** the link-header CRC
validates. CRC success alone is near-conclusive; port becomes optional.

### 4.4 BACnet/IP (ANSI/ASHRAE 135 Annex J, UDP/47808)

| Signal | Tier | Detail |
|--------|------|--------|
| UDP/47808 | T0 | Service port |
| BVLC Type `81` | T1 | byte 0 = BACnet/IP |
| BVLC Function in 0x00–0x0B | T2 | e.g. `0A` Orig-Unicast, `0B` Orig-Broadcast, `04` Forwarded |
| BVLC Length consistency | **T3** | bytes 2–3 == UDP payload length |
| NPDU version `01` | T1 | first NPDU byte; BACnet protocol version |
| NPDU control flags | T2 | dest/src-network presence, hop count, expecting-reply |
| APDU PDU type | T2 | 4-bit type 0–7 (Confirmed/Unconfirmed/SimpleACK/…) |
| Service choice | T2 | Who-Is=8/I-Am=0 (unconfirmed), ReadProperty=12, etc. |
| Broadcast pattern | C | Who-Is/I-Am to subnet broadcast |
| Invoke ID echo | T6 | confirmed request → ComplexACK/Error echo |

**Minimal high-confidence rule:** BVLC type `81` **and** BVLC length == UDP
payload **and** NPDU version `01`. This trio holds even on a non-standard port.

### 4.5 PROFINET/IP (PN-IO acyclic over DCE/RPC, UDP/34964)

| Signal | Tier | Detail |
|--------|------|--------|
| UDP/34964 (also TCP/34964) | T0 | Service port |
| DCE/RPC version `04` | T1 | first byte (connectionless RPC) |
| RPC packet type | T2 | byte 1: request `00`, response `02`, fault `03`, ping/ack… |
| **PN-IO interface UUID** | **T5** | RPC interface UUID `DEA000xx-6C97-11D1-8271-00A02442DF7D` (xx: 01 device, 02 controller, 03 supervisor, 04 parameter-server) — **effectively conclusive** |
| Operation number (opnum) | T2 | Connect/Read/Write/Control/Release services |
| RPC length / fragment fields | T3 | body length consistent with UDP payload |
| Activity/Object UUID present | T2 | well-formed 16-byte UUIDs at fixed offsets |
| Companion protocols | C | LLDP, PTP, DCP co-present on PROFINET segments |

**Minimal high-confidence rule:** RPC version `04` **and** the **interface UUID**
matches the PN-IO family. The UUID match (T5) is the strongest single signal of
any protocol in this set and should dominate the score — far better than the
port.

> The raw-Ethernet PROFINET variants (EtherType `0x8892`) are out of scope for
> the TCP/IP-focused recogniser, but for completeness their differentiators are
> **FrameID** ranges (RT cyclic `0x8000–0xBBFF`, alarms `0xFC01/0xFE01`, DCP
> `0xFEFC–0xFEFF`), DCP **ServiceID/ServiceType** enums, fixed cyclic inter-frame
> timing, and the DCP multicast MAC `01:0E:CF:00:00:00`.

---

## 5. Statistical & behavioural differentiators (flow-level)

These do not identify a single packet but characterise a flow, useful as
tie-breakers and for the eventual Y2038 timing analysis:

- **Cyclic periodicity.** PROFINET RT and many Modbus polls are near-isochronous;
  a tight inter-arrival histogram with a dominant period is characteristic.
- **Packet-size modes.** Polling protocols cluster around a few fixed PDU sizes.
- **Directionality ratio.** Master/poll protocols show asymmetric request/response
  counts and sizes.
- **Connection longevity.** OT control sessions are long-lived; short bursts to a
  service port are more likely scans or coincidences.
- **Fan-out.** One master polling many outstations (Modbus/DNP3) vs the
  peer-to-peer/broadcast pattern of BACnet discovery.

---

## 6. Recommended evaluation model for Module 03

Refactor each dissector from `identify(pkt) -> bool` to a **scored, signal-listing**
evaluation, and aggregate per flow:

```text
DissectorResult:
    protocol : str
    score    : float        # 0.0–1.0 confidence
    signals  : list[str]    # which differentiators fired, for the report
    role     : str | None   # 'server' / 'client' if inferable

evaluate(pkt) -> list[DissectorResult]      # a packet may yield candidates
```

Scoring guidance:

1. Start from a small **port prior** (e.g. +0.2 if on the well-known port).
2. Add weighted evidence by tier: T1 small, T2 moderate, **T3/T4/T5/T6 large**.
3. **Require** at least one T3/T4/T5/T6 signal to cross the "recognised"
   threshold; T0–T2 alone yield "suspected", not "recognised".
4. **Aggregate per 5-tuple flow**, not per packet: a flow's score is the max (or
   evidence-summed) score across its packets; attribute the whole flow once it is
   identified. This recovers split-PDU and keep-alive packets.
5. **Conflict resolution:** if two protocols both score, prefer the higher tier of
   confirming evidence (a validated DNP3 CRC beats a coincidental BVLC byte).
6. **Surface evidence in the panel/report:** show *why* a protocol was flagged
   (e.g. "Modbus/TCP — MBAP length OK, FC=3, txn-id echoed"), which is far more
   defensible in a thesis than "port 502 seen".

This keeps the registry/engine architecture already in place, but replaces the
boolean port-plus-byte test with graded, structurally-validated, flow-aware
evidence — a markedly more thorough and credible evaluation.

---

## 7. Practical notes & limitations

- **Encrypted variants** (Modbus/TCP Security, OPC UA, BACnet/SC) defeat payload
  DPI; the most you can extract is the TLS handshake (SNI/ALPN/cert) — record it
  as "encrypted, candidate <proto>" rather than forcing a cleartext match.
- **Capture truncation (snaplen).** If the capture was taken with a short snap
  length, payload bytes needed for T1–T5 may be missing; fall back to port +
  flow behaviour and flag low confidence.
- **Fragmentation & reassembly.** IP fragments and TCP segmentation must be
  reassembled before structural checks; otherwise length fields will not match.
- **False-positive budget.** Document the chosen score threshold and validate it
  against a labelled corpus (e.g. the public S4x/4SICS/ICS pcap sets, Wireshark
  sample captures) so the thesis can report precision/recall, not just "it ran".

---

## 8. References & comparable tooling

- Modbus Organization — *Modbus Messaging on TCP/IP Implementation Guide* (MBAP).
- IEC 61158 / PROFINET — PN-IO services over DCE/RPC; PN-IO interface UUIDs.
- RFC 1006 — ISO Transport Service on top of TCP (TPKT), used by S7comm.
- IEEE 1815 — DNP3 (link-layer framing, CRC polynomial 0x3D65).
- ANSI/ASHRAE 135, Annex J — BACnet/IP (BVLC).
- Wireshark **heuristic dissectors** — the canonical "try-parse, accept if valid"
  model; reference implementations for all five protocols.
- **Zeek** + Spicy / ICSNPP analysers — flow-level OT protocol parsers.
- **nDPI**, **Suricata/Snort** ICS rule sets — production multi-signal classifiers.

---

*End of reference. This document is descriptive of passive analysis techniques
only; nothing here emits traffic or interacts with live devices.*

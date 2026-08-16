================================================================================
  Y2038 Inspector  –  README
  Passive PCAP-based Y2038 Epoch Overflow Analysis for OT Networks
  MSc Ethical Hacking and Cyber Security – Research Thesis Tool
================================================================================

Author  : Ewan Robinson
Version : 0.12.8
For     : Academic research use only


───────────────────────────────────────────────────────────────
  OVERVIEW
───────────────────────────────────────────────────────────────

Y2038 Inspector is a modular Python application for the PASSIVE, static analysis of PCAP and PCAPNG network capture files. Its research purpose is to detect timestamps, protocol fields, and OT device behaviours that may indicate exposure to the Unix Year-2038 (Y2038) epoch overflow vulnerability.

"Passive" is strict: the tool only ever READS capture files. It never transmits, injects, replays, or solicits traffic of any kind. There is no network I/O.

The Unix signed 32-bit epoch overflows at:
    03:14:07 UTC on 19 January 2038   (0x7FFFFFFF seconds since 1970-01-01)


───────────────────────────────────────────────────────────────
  CHANGELOG
───────────────────────────────────────────────────────────────


  v0.12.8  (current)
    • Verification pass across all eight protocols (Modbus, PROFINET, S7comm, MMS/IEC 61850, DNP3, BACnet, NTP, TCP/IP). Each was checked on three cases: constant protocol framing in the epoch range (must stay clean), a safe 64-bit field (must stay clean), and a genuine varying 32-bit epoch (must be caught). All eight pass; the real captures (Seaview register epoch and offset-28 embedded, plus the BACnet/Modbus pass/fail files) are unchanged.
    • Closed one edge found during that pass: a 32-bit read straddling the zero padding of a big-endian 64-bit field could read as a "round" value (low 16 bits zero) and look like a clock. A real per-second timestamp never lands exactly on a 65536-second boundary, so the deep scan now rejects those low-16-zero values as misalignment artifacts.

  v0.12.7
    • Confirmed the v0.12.6 fixes apply to EVERY protocol, not just Modbus and BACnet. All modules route embedded detection through the one deep-sc augmentation, so the constant-framing and 64-bit-seconds fixes are shared by all of them; Modbus is the only module with its own register scan and it was already fixed. Verified with a cross-protocol test: a constant header value in the epoch range, and a safe 64-bit-seconds field, produce no false positive for any protocol.
    • NTP now carries an "era-bit marker" in Module 05: the MSB of the 32-bit seconds-since-1900. SET (=1) means the clock is in era 0's upper half (1968-2036) - the current epoch, expected today. CLEAR (=0) on a live clock points to era 1 (past the 2036 wrap) - a possible sign the rollover is already in effect; MIXED across packets is flagged for investigation.
    • The packet-detail proof window highlights the era byte with that same current-epoch / next-epoch reading, so the on-wire bit and its meaning are visible per packet alongside the version and timestamp fields.

  v0.12.6
    • Fixed two false-verdict bugs found with the synthesized BACnet/Modbus 32-bit pass/fail test captures (pass = safe 64-bit field, fail = vulnerable 32-bit field). Both were program-logic faults, not bad pcaps.
      (1) The deep scan was reporting the constant BACnet BVLC header (0x810a0010, which happens to decode to 2038-08-08) as an embedded epoch. A real clock varies across packets; a fixed header doesn't - so a 32-bit embedded candidate now has to actually move (>= a handful of distinct values and >= a minute of spread) before it's believed. This only gates the unstructured embedded scan; the structured protocol analysers are unaffected.
      (2) A 64-bit SECONDS epoch (high word zero, value fits in 32 bits) was not recognised as 64-bit, so its low half got flagged as a Y2038 risk. Both the Modbus register scan and the deep scan now recognise the 64-bit field and suppress the 32-bit sub-read, so a safe 64-bit clock reads as not-vulnerable. Net: pass captures are clean, fail captures alert, and the NTP background in the test files still (correctly) flags Y2036. The real captures are unchanged - Seaview's genuine register epoch and its varying offset-28 embedded timestamps are still detected.
 
  v0.12.5
    • Made every Module 05 finding examinable down at the packet, on the big vessel test capture where it wasn't. The Modbus "Y2038 potential" verdict now highlights the actual register epoch in the packet-detail window: the locator was using strict register extraction while the analyser had fallen back to its loose extraction (base offset 8/9), so it found nothing per packet - it now mirrors the analyser and shades the register pair (e.g. registers 2-3, lo-hi, = 2031-05-08) plus any calendar block.
    • Embedded / "deep payload scan" findings are now examinable too. The analysis records the confirmed byte offset of an embedded epoch (field_locations); the detail window highlights exactly those bytes ("CONFIRMED embedded epoch @ offset N"), and Module 01 colours precisely the rows whose payload carries an epoch at that confirmed offset - not a whole protocol, and not the noisy per-packet guesses. On Seaview this pins the offset-28 timestamps in the 6500-6506 flows.
 
  v0.12.4
    • The packet-detail proof view now gives every protocol the same field-by-field evidence NTP got: Modbus (unit/function code, byte count, the time registers), DNP3 (link start + the 48-bit ms time), S7comm (S7 protocol id/ROSCTR + BCD DATE_AND_TIME), MMS/IEC 61850 (TPKT/COTP + UtcTime SecondSinceEpoch), BACnet (BVLC + structured Date/Time tags) and PROFINET (FrameID + a note on its PTP 48-bit time). For the protocols whose time isn't a 32-bit epoch, the highlighted field is the evidence that they're safe.
    • Module 01 now colour-codes packet rows by protocol, with a colour key under the filter bar, so a given protocol's packets are easy to pick out when only some of them carry a timestamp. Selecting a row (or choosing a protocol in the filter) brightens every row of that protocol so you can trace it through the list.
 
  v0.12.3
    • Corrected the NTP write-up. The 2036 rollover is a property of the NTP PACKET FORMAT (a 32-bit unsigned seconds-since-1900 field) and applies to EVERY version v1-v4 equally - it is not "only NTPv1". NTPv4 adds an era-number convention (RFC 5905) to interpret the wrap, but the era is not carried in the packet even in v4, so v4 is still subject to the same wire wrap. The analysis now says this plainly and reports the version seen without implying the exposure is version-specific.
    • Fixed the Module 01 packet detail not highlighting the trigger bytes. When a packet's flow wasn't attributed (e.g. a suspected protocol), the proof pane fell back to the generic scanner, which can't recognise NTP's 1900-epoch timestamps - so nothing was shaded. It now infers the protocol from the well-known port (123 -> NTP, 502 -> Modbus, ...) so the right byte locator runs, shades both the hex AND the ASCII column in bright colours, titles the pane with how many fields were highlighted, and logs any locate failure instead of failing silently.
 
  v0.12.2
    • Fixed a regression where captures that used to raise alerts went quiet. The deep-scan capture-window check (added in 0.11.0) was HARD-dropping any embedded epoch whose decoded date wasn't within ~a day of the capture - which is exactly wrong for a 2038 audit, since a device with a wrong or already-rolled-over clock is the thing you want to catch. The window match is now a confidence signal, not a gate: off-window epochs are still reported (flagged "outside the capture window - verify"), while coincidental byte patterns are held out by requiring strong cross-packet agreement.
    • NTP analysis now calls out the protocol VERSION explicitly: v1-v3 have no era mechanism (fully exposed to the 2036 wrap), and even v4's era isn't carried in the on-wire timestamp - so the version is reported and factored into the reasoning.
    • New protocol: MMS / IEC 61850-8-1. It shares TCP/102 with S7comm, so S7 now only *confirms* on its 0x32/0x72 protocol-id, and MMS is recognised from the OSI session/presentation/ACSE + BER-encoded MMS PDU that S7 never has. Ambiguous ISO-on-TCP (setup-only / unsampled data) shows as suspected for both rather than being mislabelled. The MMS analyser targets IEC 61850 UtcTime - a 32-bit SecondSinceEpoch (seconds since 1970): unsigned it wraps in 2106, signed it overflows in 2038, so it's treated as in scope. Byte locator + Module 01 proof view included.
 
  v0.12.1
    • Low-confidence analysis. A protocol that only scored weakly (or showed in very few packets) is now still analysed - samples are collected for any dissector above a suspicion floor, not just the flow winner - and its results are shown in RED in Module 05 with a "(low confidence)" label, so a weak match isn't silently dropped but is clearly flagged.
    • Double-click a Module 05 row for the general reasoning; it now points you to Module 01 for the exact proving bytes rather than repeating them.
    • Module 01 packet detail is Wireshark-style: alongside the layer/field tree and hex dump, a "Time-field proof" pane shades the exact bytes the analysis used (Modbus registers, NTP timestamps, or a possible embedded epoch) and annotates each with what it is and why it matters (new modules/time_analysis/locate.py does the per-packet locating).
    • Child windows stay in front and can't be lost behind the main window (packet detail, reasoning, evidence, network map, asset inventory), and every save/open/result dialog is parented so it appears on top too.
    • How-To / help text rewritten for the current workflow (2036 + 2038, collapsible panels, low-confidence reds, double-click-for-proof).
 
  v0.12.0
    • Every module panel (03, 05, 01) is now a collapsible section with a >/v toggle bar, the same way the How-To panel folds - so you can tidy the window down to whatever you're working on.
    • New fallback protocol: TCP/IP. Traffic no OT dissector claimed is now recognised as generic TCP/IP (it scores at the recognition floor, so any real OT protocol on the same flow still wins) and its payloads are scanned for an embedded Unix epoch - the same 2038/2036 exposure - via the deep scan. TCP's own Timestamps option (RFC 7323) is noted as a relative counter, not an epoch, so it isn't mistaken for one.
    • Module 03: when exactly two protocols are recognised, the panel now notes that one is most likely layered on / derived from the other (the base being TCP/IP if present, else the higher-traffic protocol) rather than treating them as two independent stacks.
    • Module 05: the verdict summary and the sample-percentage dropdown share one header line now, giving the results tree the vertical room to show every protocol at once.
    • Headers/labels updated throughout to read Y2036 / Y2038 (the tool now reports both rollover dates), and the full-reasoning window gained a "Rollover boundary" and a "What to check next" section tailored to each verdict.
 
  v0.11.3
    • NTP is now flagged as a Y2036 ROLLOVER, not "not vulnerable". Its 32-bit seconds-since-1900 field overflows on 2036-02-07 - the same class of fixed-width epoch-rollover bug as Y2038, two years earlier - so it now gets its own alert verdict (new "rollover-2036") shown in orange, with a "⚠ Y2036 … must be checked" summary, ranked between VULNERABLE and potential. The reasoning still makes clear it is a different epoch from Unix 2038 (1900 vs 1970), so it does not overflow a signed Unix time_t in 2038 - it is the 2036 wrap that must be remediated (era-aware clients or replacement).
    • The Module 05 verdict column is renamed from "Y2038" to "Rollover" and verdict labels now name the year (Y2038 VULNERABLE / Y2038 potential / Y2036 ROLLOVER), since the tool now reports more than one rollover date.
 
  v0.11.2
    • Fixed the real reason time analysis found nothing: on some installs the file modules/time_analysis/__init__.py was missing, so Python loaded the folder as a namespace package and the analyse_* functions disappeared with a confusing "(unknown location)" ImportError — which was then swallowed, leaving an empty result. The logging added in 0.11.1 is what surfaced this.
    • The fix makes the import resilient: the dispatcher logic now lives in a uniquely-named dispatcher.py, __init__.py just re-exports it, and the loader falls back to `from modules.time_analysis.dispatcher import …` if __init__.py is absent. So the analysis runs even when that init file is missing (a warning is logged so you can restore it). No behaviour change when the package is intact.
 
  v0.11.1
    • Fixed: a recognised time-bearing protocol (e.g. NTP) could be analysed correctly yet the window still report "nothing time-bearing found". The cause was a single catch-all around the analysis worker: if a later stage (the raw deep scan) tripped on an odd payload, it discarded the results already produced by the earlier stages. Each stage is now guarded on its own, so a failure in one can never wipe another's output, and those results reach the Module 05 panel as intended.
    • Added logging. A central rotating log (y2038_inspector.log, ~1 MB cap, set Y2038_LOG to relocate) records the flow at INFO level - one line per milestone (file chosen, load finished with recognised protocols and sample counts, analysis started, each protocol's verdict, completion) - with full tracebacks on any error. Deliberately one line per milestone, not per packet, so the log stays small and readable.
    • The raw deep scan and each per-protocol analyser are now individually exception-guarded and logged, so a problem is recorded rather than silently swallowed.
 
  v0.11.0
    • New protocol: NTP / SNTP (UDP/123). A dissector recognises it from the version/mode/stratum header and a recent transmit timestamp, and a new Module 05 analyser decodes the four 64-bit NTP timestamps. NTP carries a 32-bit seconds-since-1900 field which is NOT the Unix 2038 rollover, but DOES wrap at the end of NTP era 0 on 2036-02-07 06:28:16 UTC — the "Year 2036 problem". That 2036 exposure is flagged prominently while the Y2038 verdict stays accurate (not-vulnerable, different epoch).
    • Deep-scan capture-window validation. The embedded-timestamp scan now takes the capture's own first/last packet time and keeps a candidate only if its decoded values fall inside that window (with tolerance for clock skew). This removes the coincidental "epoch-range" byte patterns that previously showed up as false positives in SNMP/DHCP/mDNS traffic, and each surviving hit reports whether it advances like a live clock. The capture window is gathered during load and threaded through the analysis automatically.
 
  v0.10.0
    • Modbus time detection now recognises a LIBRARY of register time layouts, not just a Unix epoch. New: structured calendar (6 registers — year, month, day, hour, minute, second) and a 7-register variant (with sub-second / weekday). These are the most common real-world Modbus RTC readouts and were previously invisible, which is why a long Modbus capture could report "no time data" even when a clock was clearly being polled. Calendars are reported as genuine time data and correctly classified as NOT a Y2038 exposure (each field is an independent integer, with no 32-bit seconds counter to overflow). The 32-bit epoch case is still flagged POTENTIAL; a strongly corroborated, advancing calendar now takes precedence over a coincidental 2-register epoch match.
    • Register extraction has a tolerant fallback: if strict MBAP length checks match nothing, a looser pass recovers the register block so the scan still has data to work with.
    • Note on MITRE Caldera for OT: its Modbus plugin reads/writes registers via PyModbus and has no native time type, so there is no time-structure library to import from it — the protocol itself has none. The layouts above are the vendor conventions that actually carry time on the wire.
 
  v0.9.2
    • Time-field analysis no longer blocks the packet load. It now runs in its own background thread AFTER the load finishes, with a visible animated "Analysing time fields…" spinner on the panel and a busy cursor — so it always shows activity instead of sitting silently on "awaiting analysis". (The long wait on a big capture is the Scapy packet parse during load, not the analysis, which is now bounded to a couple of seconds at most.)
    • Deep scan is bounded (≤600 sampled payloads, ≤256-byte offset) so it stays fast on any capture size; ~0.1s even on tens of thousands of large packets.
    • Small load speed-up: the row builder no longer re-imports Scapy layer classes on every packet.
 
  v0.9.1
    • Launcher now reports the real cause of a GUI start-up failure. tkinter is checked on its own, and a failure importing the application modules prints the actual missing module (and a hint to check the file layout / clear __pycache__) instead of always blaming tkinter.
 
  v0.9.0
    • Deeper time analysis. As well as each protocol's standard time field, a cross-packet "deep scan" now looks for a timestamp embedded anywhere in the payload (e.g. tunnelled or vendor-buried within the TCP/IP capture). It corroborates a candidate across many packets at the same byte offset — so a 32-bit epoch only counts if it shows up consistently, keeping false positives down. An embedded 32-bit epoch raises a protocol's verdict to POTENTIAL; an "Embedded (deep scan)" row also appears even when no OT protocol was recognised.
    • NEW Module 06 – Asset Inventory. From the ports each host serves vs. uses, the protocols it speaks, and the bytes inside the packets, the tool makes a passive guess at what each device is (PLC, RTU, building controller, SCADA master), and pulls out identifiers — Modbus unit IDs and function codes (incl. whether it's being written to), and any printable device/vendor strings. Analyse › Asset Inventory… (Ctrl+I), with a detail view and CSV/JSON export. All inference is from observed traffic — nothing is sent.
 
  v0.8.1
    • Time-field analysis now samples a chosen PERCENTAGE of each protocol's packets rather than a fixed handful. A "Sample for time analysis" dropdown (1/5/10/25/50/100%) on the Module 05 panel sets it; the engine keeps one payload in every (100/percent) as it streams, capped per protocol for safety. Higher percentages give a better chance of catching a register-mapped timestamp.
    • Pop-up hints make the speed trade-off clear: a hover tooltip on the control, a warning dialog when a heavy percentage (≥50%) is chosen, and an "Analysing time fields (N% sample)…" status while it runs.
 
  v0.8.0
    • NEW Module 05 – Time-Field Analysis. After a protocol is recognised, a per-protocol analyser works out HOW that protocol carries time and whether that is exposed to the Year-2038 (signed 32-bit seconds) rollover, with full reasoning. Results show on a new panel between the protocol panel and the packet rows; double-click a protocol for the reasoning and any packet evidence.
      - Modbus/TCP: no native time type; detects an epoch mapped across registers and decides 32-bit (two 16-bit registers → potential Y2038 exposure) vs 64-bit (four registers → not exposed) by combining the registers and testing which width lands on a sane present-day date. Nested 32-bit halves of a 64-bit value are suppressed so a 64-bit clock isn't mis-flagged.
      - DNP3/TCP: 48-bit milliseconds since 1970 — NOT 32-bit seconds, so not Y2038-exposed (the "non-standard time header" case).
      - S7comm: BCD DATE_AND_TIME / 12-byte DTL / 64-bit LDT — structured or 64-bit, not exposed.
      - BACnet/IP: structured Date+Time octets — not exposed.
      - PROFINET/IP: PTP 48-bit seconds + 32-bit ns — not exposed.
    • The whole project is now GPLv3: every source file carries the licence header, plus a LICENSE file (add the verbatim COPYING from gnu.org for distribution).
 
  v0.7.0
    • Show-protocol filter now lists the recognised OT protocols too (e.g. "OT · S7comm", "OT · Modbus/TCP"), so you can view just the packets of an OT conversation — handy because those rows show only "TCP"/"UDP" in the Protocol column (Scapy doesn't natively decode them). Each packet is tagged with the OT protocol the engine attributed to its flow.
    • Network Map gains a graphical view: a second "Graph" tab draws the hosts as nodes, conversations as edges (OT highlighted and labelled), and each subnet as a dashed box, on a scrollable canvas — no Graphviz needed to look at it. The drawing exports to PostScript (convertible with ps2pdf / ImageMagick); DOT/JSON/CSV exports remain.
 
  v0.6.0
    • Faster dissection: the IP/transport/payload is now pulled out of each packet exactly once (a PacketContext) and shared across all five dissectors, instead of each re-parsing it. Once a flow is positively confirmed, the rest of its packets are attributed without re-running every dissector — captures dominated by a few long conversations get the biggest win.
    • Packet viewer: a "Show protocol" filter narrows the listing to a single protocol (filtering on the Protocol column); an "N of M" caption shows how many rows match.
    • NEW Module 04 – Network Map. A passive subnet → host → peer tree built from the IP conversations seen during the load, in a child window (Analyse › Network Map…, Ctrl+M), exportable to Graphviz DOT, JSON, and a CSV edge list for feeding into a diagram tool.
 
  v0.5.1
    • Busy cursor (watch / hourglass) shown during potentially slow operations: file load, on-demand packet re-read for the detail window, CSV export, and printing. Cleared on completion or error.
    • Fix: added the missing `Optional` import in gui_main.py that prevented the GUI from launching.
 
  v0.5.0
    • Module 03 recognition is now SCORED, not boolean. Each dissector returns a confidence (0.0–1.0) plus the list of differentiators that fired, and recognition requires a *confirming* check (structural length / CRC / interface-UUID / connection-setup) above a threshold — the well-known port is now only a weak prior. Evidence is aggregated per 5-tuple flow. Confirming checks added: Modbus MBAP length consistency, DNP3 data-link CRC validation, S7comm TPKT length + COTP CR/CC setup, BACnet BVLC length consistency, and PROFINET PN-IO interface-UUID presence.
    • Protocol panel rebuilt: per-protocol status lamp (● recognised / ◐ suspected / ○ absent), score, packet and flow counts. Double-click a protocol row to open an Evidence window listing the exact differentiators that fired, with the score and a legend.
 
  v0.4.0
    • Dissectors reworked to recognise the TCP/IP-encapsulated forms of each protocol; an IP (IPv4/IPv6) layer is now required for a match. PROFINET recognition moved from raw Ethernet (EtherType 0x8892) to the IP form, PN-IO acyclic over DCE/RPC on UDP/34964. DNP3 narrowed to its TCP/IP form (TCP/20000).
    • Packet viewer: double-click any row to open a child detail window showing every header field (per-layer tree) plus a hex dump of the whole frame. The packet is re-read on demand (streaming), so detail view does not hold all packets in memory.
 
  v0.3.0
    • NEW Module 03 – passive OT Protocol Recognition dissector. Recognises Modbus/TCP, PROFINET, S7comm, DNP3 and BACnet/IP in a loaded capture using a modular per-protocol dissector registry.
    • NEW main-window panel – OT Protocol Recognition. Lights an indicator per protocol detected, with per-protocol packet counts and a plain-language summary line.
    • Recognition runs inside the existing streaming read pass, so it adds no extra file I/O.
    • Compact 4-row ASCII wordmark header (single horizontal strip).
    • Caldera material removed: the tool is a self-contained passive analyser with no external adversary-emulation dependency.
 
  v0.2.0
    • File menu bar: Open / Print / Save As CSV / Close / Exit + accelerators
    • Packet viewer: one-line-per-packet Treeview (# Timestamp Proto Src Dst Len Info) populated via background thread (GUI stays responsive)
    • CSV export (stdlib csv); cross-platform print (lpr/lp, os.startfile)
 
  v0.1.0
    • Initial release: file selection, magic-byte validation, metadata display

───────────────────────────────────────────────────────────────
  REQUIREMENTS
───────────────────────────────────────────────────────────────
  Python 3.9 or later  (3.11+ recommended)
      python --version

  Operating system – tested on:
    • Ubuntu 24.04 LTS / 22.04 LTS / Debian 12
    • Windows 10 / 11
    • macOS 13 (Ventura) and later

  Linux note: passive PCAP analysis does NOT require root/sudo.

  See requirements.txt for the full, ordered install instructions.


───────────────────────────────────────────────────────────────
  PYTHON PACKAGE DEPENDENCIES
───────────────────────────────────────────────────────────────

  Package   Version   Purpose
  ──────────────────────────────────────────────────────────────
  scapy     >= 2.5.0  PCAP streaming read (PcapReader), packet dissection,
                      one-line summaries, and the native OT layers used by
                      Module 03 (scapy.contrib.modbus, the pnio PROFINET
                      layer). No separate protocol library is required.
  tkinter   stdlib    GUI framework (Linux: install python3-tk separately).
  csv       stdlib    CSV export.
  threading stdlib    Background packet-load + recognition thread.
  subprocess stdlib   POSIX printing via lpr/lp.

  The S7comm, DNP3 and BACnet/IP recognisers in Module 03 use small, self-contained magic-byte / port heuristics and require no extra packages.

  ── Virtual environment (recommended; mandatory on Ubuntu 24.04 / PEP 668) ──

      python3 -m venv venv
      source venv/bin/activate            # Linux / macOS
      .\venv\Scripts\Activate.ps1         # Windows PowerShell
      pip install -r requirements.txt

  ── tkinter on Linux ───────────────────────────────────────────────

      sudo apt-get install python3-tk     # Debian / Ubuntu
      sudo dnf install python3-tkinter     # Fedora / RHEL

  ── Scapy system dependency (Linux) ────────────────────────────────────

      sudo apt-get install libpcap-dev tcpdump


─────────────────────────────────────────────────────────────────
  PROJECT STRUCTURE
─────────────────────────────────────────────────────────────────

  y2038_inspector/
  ├── y2038_inspector.py        Main launcher: VERSION constant, compact ASCII
  │                             wordmark, how-to text, GUI/CLI dispatcher.
  ├── modules/
  │   ├── __init__.py           Package init; re-exports shared constants.
  │   ├── logsetup.py           Central logging setup (rotating file, INFO
  │   │                         flow milestones, tracebacks on errors).
  │   ├── file_loader.py        Module 01: PCAP loader, magic-byte validation,
  │   │                         metadata, one-line-per-packet Treeview with a
  │   │                         per-protocol filter, packet-detail window, CSV
  │   │                         export, print, close. Drives Module 03 during
  │   │                         the streaming read and captures its tally.
  │   ├── protocol_dissector.py Module 03: passive, scored OT protocol
  │   │                         recognition. Per-protocol dissector registry +
  │   │                         flow-aware engine + IP-conversation tally.
  │   ├── network_map.py        Module 04: passive network map built from the
  │   │                         IP-conversation tally — subnet/host/peer tree
  │   │                         + graphical view, DOT/JSON/CSV/PostScript export.
  │   ├── time_analysis/        Module 05: per-protocol time-field analysis,
  │   │   ├── __init__.py       run after a protocol is recognised. __init__.py
  │   │   ├── dispatcher.py     is a thin re-export of dispatcher.py (the real
  │   │   │                     entry point: registry + analyse_* functions), so
  │   │   ├── base.py           the import API survives even if __init__.py is
  │   │   ├── deep_scan.py      lost. Decides 32- vs 64-bit (vs structured) time
  │   │   ├── modbus_time.py    and Y2038 exposure; deep_scan finds timestamps
  │   │   ├── dnp3_time.py      embedded anywhere and validates them against the
  │   │   ├── s7comm_time.py    capture's own time window. One module per
  │   │   ├── bacnet_time.py    protocol + a shared base and a cross-packet scan.
  │   │   ├── profinet_time.py  ntp_time covers NTP/SNTP and its 32-bit
  │   │   ├── ntp_time.py       seconds-since-1900 field (the 2036 era rollover).
  │   │   ├── mms_time.py       MMS / IEC 61850 UtcTime (32-bit SecondSinceEpoch
  │   │   │                     since 1970 -> Y2038/Y2106).
  │   │   ├── tcpip_time.py     Fallback: scans ordinary TCP/IP payloads for an
  │   │   │                     embedded epoch (same 2038/2036 exposure).
  │   │   └── locate.py         Finds the exact time-field bytes in one packet,
  │   │                         for the shaded proof view in Module 01.
  │   ├── asset_inventory.py    Module 06: passive asset inventory — infers
  │   │                         device role/type and pulls identifiers from
  │   │                         packet data; child window, CSV/JSON export.
  │   └── gui_main.py           Main Tkinter window: header, File + Analyse
  │                             menus, How-To toggle, Protocol + Time-Field
  │                             panels, scrollable module area, status bar.
  ├── docs/
  │   └── protocol_identification_differentiators.md   Differentiator catalogue.
  ├── LICENSE                   GPLv3 notice (add verbatim COPYING from gnu.org).
  ├── ReadMe.txt                This file.
  └── requirements.txt          pip dependencies + ordered install guide.


────────────────────────────────────────────────────────────────
  USAGE
────────────────────────────────────────────────────────────────
  GUI mode (default):
      python y2038_inspector.py

  CLI mode:
      python y2038_inspector.py --cli
      python y2038_inspector.py --cli --file /path/to/capture.pcap

  Version / Help:
      python y2038_inspector.py --version
      python y2038_inspector.py --help

  ── GUI menu bar shortcuts ────────────────────────────────────────────
  Ctrl+O   Open a PCAP file        Ctrl+W   Close current file
  Ctrl+P   Print packet listing    Ctrl+Q   Exit application
  Ctrl+S   Save packet listing as CSV

  ── Packet detail (double-click) ────────────────────────────────────────
  Double-click any row in the packet viewer to open a child window with:
    • Decoded header fields – a per-layer tree listing every field (name → value) across the whole layer stack.
    • Raw bytes – a hex dump of the entire frame (headers + payload). Press Esc or Close to dismiss. The packet is re-read from the file on demand, so this works without keeping every packet in memory.


───────────────────────────────────────────────────────────────────
  MODULE 03 – OT PROTOCOL RECOGNITION  (passive)
────────────────────────────────────────────────────────────────────
  When a capture is loaded, each packet is passively scored against a registry of OT protocol dissectors. Every recogniser targets the TCP/IP- encapsulated form of its protocol and requires an IP (IPv4/IPv6) layer. Each dissector contributes a confidence score and the differentiators that fired; the well-known port is a weak prior, and a protocol is only marked "recognised" when a confirming check (structural length / CRC / interface-UUID / connection-setup) succeeds AND the score crosses the threshold (default 0.50). Otherwise it is "suspected". Evidence is aggregated per 5-tuple flow. Double-click a protocol in the panel to see its evidence.

  Protocol      Strongest confirming check (TCP/IP form)      Tier
  ──────────────────────────────────────────────────────────────────
  Modbus/TCP    MBAP length consistency / native Scapy parse  T3 / T6
  PROFINET/IP   PN-IO DCE/RPC interface-UUID present          T5
  S7comm        TPKT length consistency / COTP CR-CC setup    T3 / T6
  DNP3/TCP      data-link header CRC validates (poly 0x3D65)  T4
  BACnet/IP     BVLC length consistency + NPDU version        T3

  Weak priors used for scoring but never sufficient alone: the well-known port (TCP/502, TCP/102, TCP/20000, UDP/47808, UDP/34964) and the leading magic/version byte (MBAP proto-id 0, TPKT 0x03, DNP3 0x05 0x64, BVLC 0x81, RPC v4). See docs/protocol_identification_differentiators.md for the full differentiator catalogue and the scoring rationale.

  Note: the raw-Ethernet PROFINET RT/DCP variant (EtherType 0x8892, no IP) is intentionally out of scope for this TCP/IP-focused recogniser.

  Recognition identifies which protocols are present. Full application-layer field decoding (e.g. extracting embedded 32-bit timestamps) is the remit of a later module. Adding a protocol means subclassing ProtocolDissector and appending it to the DISSECTORS registry – nothing else changes.


───────────────────────────────────────────────────────────────────
  SUPPORTED FILE FORMATS
────────────────────────────────────────────────────────────────────
  Format     Extension   Magic bytes (hex)       Notes
  ─────────────────────────────────────────────────────────────────
  libpcap    .pcap       A1 B2 C3 D4 / D4 C3 B2 A1   BE / LE
  libpcap    .pcap       A1 B2 3C 4D / 4D 3C B2 A1   BE / LE nanosecond
  pcapng     .pcapng     0A 0D 0D 0A                 Section Header Block


───────────────────────────────────────────────────────────────────
  PLANNED MODULES  (future thesis development)
───────────────────────────────────────────────────────────────────

  Module 02 – Epoch Scanner
    Scan packet timestamps and embedded 32-bit fields against Y2038 boundaries.

  Module 07 – Protocol Field Decoder
    Deep decode of recognised OT protocols to extract application-layer
    32-bit timestamp fields for Y2038 evaluation.

  Module 08 – Heuristic Analyser
    Detect timestamp roll-back anomalies; statistical inter-packet timing.

  Module 09 – Report Generator
    Structured JSON and PDF reports suitable for thesis appendix.


───────────────────────────────────────────────────────────────────
  REFERENCES
───────────────────────────────────────────────────────────────────

  [1]  Y2038 problem – GNU C Library manual:
       https://www.gnu.org/software/libc/manual/html_node/Year-2038.html
  [2]  Scapy documentation:
       https://scapy.readthedocs.io/en/latest/
  [3]  Scapy contrib Modbus layer:
       https://scapy.readthedocs.io/en/latest/api/scapy.contrib.modbus.html
  [4]  Scapy PROFINET IO (pnio) layer:
       https://scapy.readthedocs.io/en/latest/layers/pnio.html
  [5]  Modbus Messaging Implementation Guide (MBAP header):
       https://modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf
  [6]  S7comm over TPKT/COTP – ISO-on-TCP, RFC 1006:
       https://datatracker.ietf.org/doc/html/rfc1006
  [7]  DNP3 (IEEE 1815) overview:
       https://en.wikipedia.org/wiki/DNP3
  [8]  BACnet (ANSI/ASHRAE 135):
       http://www.bacnet.org/
  [9]  Python tkinter documentation:
       https://docs.python.org/3/library/tkinter.html
  [10] Wireshark LibpcapFileFormat:
       https://wiki.wireshark.org/Development/LibpcapFileFormat
  [11] IETF pcapng draft:
       https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng
  [12] IEC 62443 – IACS Security:
       https://www.iec.ch/iec62443
  [13] NIST SP 800-82 Rev.3 – OT Security:
       https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final
  [14] Python PEP 8:
       https://peps.python.org/pep-0008/
  [15] Unicode block elements (▀ ▄ █):
       https://www.unicode.org/charts/PDF/U2580.pdf


──────────────────────────────────────────────────────────────────
  ACADEMIC INTEGRITY
──────────────────────────────────────────────────────────────────
  This software was developed as part of an MSc thesis in Ethical Hacking and Cyber Security. All external code references are cited inline in source files. This tool is for use in controlled lab environments with explicit athorisation to analyse the network traffic captures under test.

  Being passive, the tool reads capture files only and emits no traffic.
  Do NOT analyse captures you are not authorised to handle.

================================================================================

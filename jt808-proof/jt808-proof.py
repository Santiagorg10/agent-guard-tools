#!/usr/bin/env python3
"""The JT/T 808 proof harness of G339 (D-484): the offline replay and the lead's production reads.

Stdlib only, Python 3.9 or later. It builds and parses JT/T 808 frames (0x7E delimiting, 0x7D escaping,
XOR checksum), replays frames to a Traccar `jt808` listener and records the message id of every downlink
the server sends back, reads a Traccar REST API by counts, reads a Traccar log on stdin by counts, and
compares two identifiers read on stdin. It prints counts, digit counts and last fours only: never a
payload, a coordinate, an identifier beyond its last four digits, a value of `password`, a token or a
response body. One exception, by design: `candidate --to-pipe` writes one terminal id to stdout, for a
pipe into `compare`; without --to-pipe it writes no id (exit 2), and it refuses a terminal too.

Modes (each prints counts lines on stdout; exit 0 ok, 1 a check failed, 2 usage or input):

    --self-test [--samples Jt808ProtocolDecoderTest.java]
        frame encode and decode checks on the synthetic frames; with --samples (Traccar's own test file
        @v6.15.3, sha256 78747ca8...), every frame of that file is decoded and re-encoded byte for byte.
    env --compose deploy/prod/docker-compose.yml [--set KEY=VALUE ...] [--bind-address 127.0.0.1]
        the replay Traccar's decoder, gate, filter and time-zone keys, read from the compose's `traccar`
        service (every *_PORT, MEDIA_BUFFER_SIZE, DATABASE_REGISTER_UNKNOWN, FILTER_ENABLE, FILTER_INVALID,
        DECODER_TIMEZONE, WEB_URL, CONFIG_USE_ENVIRONMENT_VARIABLES, PROCESSING_COMPUTED_ATTRIBUTES_LAST_ATTRIBUTES),
        never retyped, as KEY=VALUE lines
        (a `docker run --env-file`). --set overrides one key (the control's JIMIPHOTO_PORT). With
        --bind-address, a <PROTOCOL>_ADDRESS line for every open protocol (teltonika included: the compose
        leaves it on its compiled default 5027) and WEB_ADDRESS, for a run without Docker's port mapping.
    register --url URL [--samples FILE]
        (a loopback URL only: Traccar's public sample ids must never be registered in production) creates
        one device per terminal id of the replay set (the synthetic ids but the unregistered one,
        and every sample id); administrator pair from TRACCAR_EMAIL and TRACCAR_PASSWORD by key name.
    replay --host 127.0.0.1 --port 5020 [--samples FILE] [--only NAME ...] [--allow-downlink 0xNNNN ...]
        sends the synthetic frames (one TCP connection per terminal id) and the samples, and prints the
        downlink message ids per synthetic frame and in total; exit 1 when a downlink id is outside
        0x8001 and 0x8100 and the ids --allow-downlink names (the control's 0x8900, a ruled acknowledgement).
    replay --nofix new|today --url URL [--settle 5]
        G342 (D-488), to the same loopback host and port as above, against a fresh proof Traccar (a loopback URL;
        the seven no-fix ids registered by `register --nofix` and holding no position yet, else exit 2): the
        alarm sequence on 9900000002 51 (a fix, a no-fix SOS at the unit's own place, the same SOS again, a plain
        no-fix, a 0,0 no-fix, a no-fix ADAS 0x01, DSM 0x01 and ADAS event 0x10, two no-fix alarm-word bit 18
        frames `overtime` and `overtime_again` (G362: a vendor extension's day-driving-overtime bit, which A3 renames
        `dayDrivingOvertime`), a fix), one frame a minute from an
        hour ago, then three trip pairs (the same route with and without one no-fix SOS row) at 30 and 10 km/h,
        asserted, and 3.6 km/h, the crawl band, reported only. Each id's frames go on one connection, held open
        until its stored rows settle. Prints per step rows, invalid rows, at_last_fix, speed_zero and alarm keys
        against NOFIX_EXPECT[new|today], and per pair trips_equal, stops_equal and distance_equal; exit 1 when a
        step or an asserted pair differs. "new" needs both traccar-jt808-attributes.py and
        traccar-nofix-alarms.py applied to the `last4 --nofix` list; "today" is the red control without them.
    register --url URL --nofix / last4 --nofix [--samples FILE]
        G342: register the seven no-fix ids instead of the replay set; list their last fours for both tools'
        --apply (exit 1, nothing on stdout, when one also ends another id of the replay set).
    last4 [--samples FILE]
        the last four of every synthetic id the proof Traccar holds, one per line: the stdin list of
        traccar-jt808-attributes.py --apply. Exit 1, and nothing on stdout, when one of them is also the
        last four of another id of the replay set (with --samples, Traccar's sample ids too), because
        --apply refuses a last four that matches two devices.
    read --url URL [--last4 NNNN] [--from ISO] [--to ISO] [--dsm] [--latency]
        positions per device, positions carrying `password`, alarm events by key, fixTime - serverTime
        in seconds; with --dsm, counts DSM positions by code, label byte and fix validity;
        TRACCAR_EMAIL and TRACCAR_PASSWORD by key name.
        With --latency (G376, D-529; --last4 required, else exit 2 before any HTTP call), three more lines
        from the same positions, no second request: `latency` (rows, groups, repeats, clock_suspect, the
        ignition counts), `latency_alarm` and `latency_all` (first, min_s, p50_s, max_s; the alarm line adds
        within_10s and within_30s). A row's delay is serverTime - deviceTime in seconds; a group is the rows
        sharing (deviceTime, alarm, dmsAlarm, adasAlarm) and its delay is its first arrival (the smallest);
        repeats = rows - groups; p50 is the lower median; a statistic is `-` when its first is 0. A row
        under -5 s or above 21600 s is clock_suspect (a unit on GMT+8 against DECODER_TIMEZONE UTC reads
        near 28800 s): counted, kept out of every statistic, and the run exits 1.
    log [--since "YYYY-MM-DD HH:MM:SS"] [--dsm] < tracker-server.log
        counts of `Attribute computation error` WARN lines, of frames in and out by message id, and,
        for an unregistered terminal id, its digit count and last four only. --since counts only the
        lines stamped at or after that time (the log's own clock: the traccar container's `date`); a line
        with no leading time is not counted under --since. A stamped line whose time is not a real time
        (`2026-13-40 ...`) is exit 1 with its stdin line number and the field named, never a bare error.
        With --dsm, counts each 0x65 item in reassembled inbound 0x0200 and 0x0704 frames;
        level is data byte 6 (UNVERIFIED ASSUMPTION), counted but never used as a gate. Its last line,
        `dsm_labels labelled=<n> distinct=<n> time_zero=<n> end_after_start=<n>` (G362), counts the items
        with a 16-byte label, the distinct (terminal id, label) pairs, the labels whose label time
        (label bytes 7 to 12) is all zero, and the flag-0x02 items whose (terminal id, label) an earlier
        flag-0x01 item carried; the label is held in memory only, never printed beyond its first byte.
    candidate --on "YYYY-MM-DD HH:MM:SS" --off "YYYY-MM-DD HH:MM:SS" [--settle 120] --to-pipe
        < tracker-server.log
        the one unregistered terminal id that is first seen at or after --on (his hands power the
        camera on), has a line no later than --off (they power it off) and has no line after --off
        plus --settle seconds: an id seen before --on, or still seen after the settle, is a scanner,
        never the camera. Counts go to stderr. Exactly one candidate, on a log that starts before --on
        and reaches --off plus --settle: with --to-pipe the id is written to stdout for a pipe into
        `compare`, exit 0. The flag is the guard, because `docker exec` without -t never gives the tool a
        terminal: without it the id is never written (exit 2), and a terminal on stdout is refused even
        with it. Otherwise nothing on stdout, exit 1: STOP.
    compare  < two lines            line 1 the frame's terminal id, line 2 the row's uniqueId; prints
        `equal=<bool> digits=<n>/<m> last4=<abcd>/<wxyz>`; equal is Traccar's own match
        (Jt808ProtocolDecoder.java:360-366: the id as sent, or with its leading zeros stripped).

Where the host has no Python, run it in a container that has one, for example:
    docker exec -i <container> python3 -c "$(cat jt808-proof.py)" log < tracker-server.log
"""

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SAMPLES_SHA256_PREFIX = "78747ca85f9bbd36"  # Jt808ProtocolDecoderTest.java @v6.15.3 (WO G339 §1b)
ENV_KEYS = (
    "MEDIA_BUFFER_SIZE", "DATABASE_REGISTER_UNKNOWN", "FILTER_ENABLE", "FILTER_INVALID",
    "DECODER_TIMEZONE", "WEB_URL", "CONFIG_USE_ENVIRONMENT_VARIABLES",
    "PROCESSING_COMPUTED_ATTRIBUTES_LAST_ATTRIBUTES",  # G342: the no-fix alarm expressions read the last fix
)
DOWNLINKS_EXPECTED = {0x8001, 0x8100}  # protocol acknowledgements only (§2e)
MSG_REGISTER = 0x0100
MSG_LOCATION = 0x0200

# Synthetic terminal ids: 12 BCD digits, fake by construction (99 0000 00 prefix), one per frame so the
# per-device counts name the frame. UNREGISTERED is never created in the proof Traccar. Each last four is
# unique across the replay set, Traccar's sample ids included, because traccar-jt808-attributes.py --apply
# names a device by its last four (the `last4` mode checks it; a sample id ends 0105, so `harsh` is 0110).
UNREGISTERED = "990000009999"
SYNTHETIC = (
    # name, terminal id, what it carries
    ("register", "990000000101", "a 0x0100 registration"),
    ("plain", "990000000102", "a 0x0200 with no item"),
    ("adas", "990000000103", "a 0x0200 with a 0x64 item (ADAS 0x01, under 47 bytes)"),
    ("dsm", "990000000104", "a 0x0200 with a 0x65 item (DSM 0x01)"),
    ("harsh", "990000000110", "a 0x0200 with a 0x70 item (type 0x02)"),
    ("password", "990000000106", "a 0x0200 with a 0x67 item"),
    ("sos", "990000000107", "a 0x0200 with alarm-word bit 0"),
    ("label", "990000000108", "a 0x0200 with a 47-byte 0x64 item carrying an alarmLabel (ADAS 0x05)"),
    ("adas_event", "990000000109", "a 0x0200 with a 0x64 item of an extension event 0x10 (no alarm)"),
    ("unregistered", UNREGISTERED, "a 0x0100 and a 0x0200 from an id the proof Traccar does not hold"),
)
SYNTHETIC_PASSWORD_ITEM = b"G339TEST"  # 8 ASCII bytes, the 0x67 item; never printed by this harness

# G342 (D-488): the no-fix proof's ids, one per sequence, never in SYNTHETIC (the G339 replay keeps its set).
# Each last four is unique across the replay set, Traccar's sample ids included (`last4 --nofix` checks it):
# a sample id ends 0200, 0210, 0228, 0241 and 0245, so these are 0251 to 0257.
NOFIX_ALARMS_ID = "990000000251"
NOFIX_TRIPS = (  # speed in km/h, the id without the alarm row, the id with it; the last pair is reported only
    (30.0, "990000000252", "990000000253"),
    (10.0, "990000000254", "990000000255"),
    (3.6, "990000000256", "990000000257"),
)
NOFIX_ASSERTED_KMH = (30.0, 10.0)  # 3.6 km/h is the crawl band (WO G342 §1c D5): reported, never asserted
NOFIX_ORIGIN = (1.0, 1.0)  # synthetic, in the open sea near 1 N 1 E: no real place; never printed
# The alarm sequence (WO G342 §1c D4): name, located, where the frame says it is, alarm word, 0x64/0x65 item.
NOFIX_STEPS = (
    ("fix_p0", True, "p0", 0, None),
    ("sos", False, "unit", 1, None),
    ("sos_again", False, "unit", 1, None),
    ("plain", False, "unit", 0, None),
    ("zero", False, "zero", 0, None),
    ("adas", False, "zero", 0, (0x64, 0x01)),
    ("dsm", False, "zero", 0, (0x65, 0x01)),
    ("dsm_belt", False, "zero", 0, (0x65, 0x08, 0x0E)),
    ("dsm_yawn", False, "zero", 0, (0x65, 0x08, 0x06)),
    ("dsm_yawn_again", False, "zero", 0, (0x65, 0x08, 0x06)),
    ("adas_event", False, "zero", 0, (0x64, 0x10)),
    # G362 (D-510): alarm-word bit 18 (a vendor extension's day-driving-overtime bit), held: A3 renames it before
    # the no-fix rows compare it with lastAlarm, so the repeat drops.
    ("overtime", False, "zero", 1 << 18, None),
    ("overtime_again", False, "zero", 1 << 18, None),
    ("fix_p2", True, "p2", 0, None),
)
# rows stored, of them valid=false, the alarm keys of the events: with both tools applied ("new") and
# without them, the head's keys but the unit not enrolled ("today", the red control).
NOFIX_EXPECT = {
    "new": {"fix_p0": (1, 0, ""), "sos": (1, 1, "sos"), "sos_again": (0, 0, ""), "plain": (0, 0, ""),
            "zero": (0, 0, ""), "adas": (1, 1, "general"), "dsm": (1, 1, "fatigueDriving"),
            "dsm_belt": (1, 1, "general"), "dsm_yawn": (1, 1, ""), "dsm_yawn_again": (0, 0, ""),
            "adas_event": (0, 0, ""), "overtime": (1, 1, "dayDrivingOvertime"), "overtime_again": (0, 0, ""),
            "fix_p2": (1, 0, "")},
    "today": {"fix_p0": (1, 0, ""), "sos": (0, 0, ""), "sos_again": (0, 0, ""), "plain": (0, 0, ""),
              "zero": (0, 0, ""), "adas": (0, 0, ""), "dsm": (0, 0, ""),
              "dsm_belt": (0, 0, ""), "dsm_yawn": (0, 0, ""), "dsm_yawn_again": (0, 0, ""),
              "adas_event": (0, 0, ""), "overtime": (0, 0, ""), "overtime_again": (0, 0, ""),
              "fix_p2": (1, 0, "")},
}


# ---------------------------------------------------------------------------- frames


def checksum(data):
    value = 0
    for byte in data:
        value ^= byte
    return value


def escape(data):
    return data.replace(b"\x7d", b"\x7d\x01").replace(b"\x7e", b"\x7d\x02")


def unescape(data):
    """Return (bytes, ok). A 0x7D not followed by 0x01 or 0x02 is kept as is and ok is False."""
    out = bytearray()
    ok = True
    i = 0
    while i < len(data):
        byte = data[i]
        if byte == 0x7D and i + 1 < len(data) and data[i + 1] in (0x01, 0x02):
            out.append(0x7D if data[i + 1] == 0x01 else 0x7E)
            i += 2
            continue
        if byte == 0x7D:
            ok = False
        out.append(byte)
        i += 1
    return bytes(out), ok


def build_frame(msg_id, terminal_id, serial, body):
    """One 2013-format frame: 0x7E, escaped (header, body, checksum), 0x7E."""
    if not re.fullmatch(r"[0-9]{12}", terminal_id):
        raise ValueError("terminal id must be 12 BCD digits")
    if len(body) > 0x3FF:
        raise ValueError("body too long")
    header = msg_id.to_bytes(2, "big") + len(body).to_bytes(2, "big") + bytes.fromhex(terminal_id)
    header += serial.to_bytes(2, "big")
    inner = header + body
    return b"\x7e" + escape(inner + bytes([checksum(inner)])) + b"\x7e"


def luhn(number):
    digits = [int(c) for c in str(number)]
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return (10 - total % 10) % 10


def decode_id(raw):
    """Traccar's decodeId (Jt808ProtocolDecoder.java:255-263): the hex dump when it is all digits."""
    serial = raw.hex()
    if re.fullmatch(r"[0-9]+", serial):
        return serial
    imei = (int.from_bytes(raw[0:2], "big") << 32) + int.from_bytes(raw[2:6], "big")
    return str(imei) + str(luhn(imei))


def parse_frame(frame):
    """Parse one 0x7E-delimited frame. Returns a dict, or None when it is not one."""
    if len(frame) < 2 or frame[0] != 0x7E or frame[-1] != 0x7E:
        return None
    inner, escapes_ok = unescape(frame[1:-1])
    if len(inner) < 13:
        return {"short": True, "escapes_ok": escapes_ok}
    msg_id = int.from_bytes(inner[0:2], "big")
    attribute = int.from_bytes(inner[2:4], "big")
    version = bool(attribute & (1 << 14))
    offset = 4 + (1 if version else 0)
    id_length = 10 if version else 6
    raw_id = inner[offset:offset + id_length]
    body_start = offset + id_length + 2
    body = inner[body_start:-1]
    return {
        "short": False,
        "escapes_ok": escapes_ok,
        "msg_id": msg_id,
        "body_length": attribute & 0x3FF,
        "body_length_ok": (attribute & 0x3FF) == len(body),
        "terminal_id": decode_id(raw_id),
        "checksum_ok": checksum(inner[:-1]) == inner[-1],
        "inner": inner,
    }


def split_frames(stream):
    """Cut a byte stream into frames as Traccar's Jt808FrameDecoder does for the 0x7E delimiter
    (Jt808FrameDecoder.java:35-91 @v6.15.3): skip to a delimiter, cut at the next one, repeat; the bytes
    after a cut are skipped up to the next delimiter. Responses come back concatenated, and a sample with a
    raw 0x7E inside is cut there, as the server cuts it."""
    frames = []
    i = 0
    while True:
        while i < len(stream) and stream[i] != 0x7E:
            i += 1
        if len(stream) - i < 2:
            return frames
        j = stream.find(b"\x7e", i + 1)
        if j < 0:
            return frames
        frames.append(stream[i:j + 1])
        i = j + 1


def bcd_now():
    now = dt.datetime.now(dt.timezone.utc)
    return bytes.fromhex(now.strftime("%y%m%d%H%M%S")), now.replace(microsecond=0)


def location_body(alarm_word=0, items=b""):
    """A 0x0200 body: located (status bit 1), at 0,0 (no coordinate is carried), stopped, now in UTC."""
    status = 1 << 1
    clock, _ = bcd_now()
    basic = alarm_word.to_bytes(4, "big") + status.to_bytes(4, "big") + bytes(4) + bytes(4)
    basic += bytes(2) + bytes(2) + bytes(2) + clock
    return basic + items


def item(item_id, data):
    return bytes([item_id, len(data)]) + data


def adas_dsm_item(item_id, alarm_type, with_label):
    """0x64 or 0x65: alarm id DWORD, flag BYTE, type BYTE (Traccar's adasAlarm/dmsAlarm), then the rest of
    the active-safety extension layout used with JT/T 808 and JT/T 1078 (47 bytes with the 16-byte
    alarm identification number, which Traccar reads as alarmLabel when the item is at least 47 bytes)."""
    data = (1).to_bytes(4, "big") + bytes([0x01, alarm_type]) + bytes(25)
    if with_label:
        data += b"G339ALARMLABEL00"  # 16 bytes
    return item(item_id, data)


def registration_body():
    return bytes(4) + b"SYNTH" + b"G339-PROOF".ljust(20, b"\x00") + b"G339T01" + b"\x00" + b"PROOF"


def fix_body(when, lat, lon, located=True, alarm_word=0, speed_kmh=0.0, items=b""):
    """A 0x0200 body at `when` (UTC): status bit 1 set when located; north and east only (status bits 2 and 3
    clear), so a coordinate is its magnitude; speed in 0.1 km/h (Jt808ProtocolDecoder.java:681)."""
    if lat < 0 or lon < 0:
        raise ValueError("synthetic coordinates are north and east")
    status = (1 << 1) if located else 0
    basic = alarm_word.to_bytes(4, "big") + status.to_bytes(4, "big")
    basic += round(lat * 1000000).to_bytes(4, "big") + round(lon * 1000000).to_bytes(4, "big")
    basic += bytes(2) + round(speed_kmh * 10).to_bytes(2, "big") + bytes(2)
    return basic + bytes.fromhex(when.strftime("%y%m%d%H%M%S")) + items


def nofix_alarm_frames(base):
    """The alarm sequence of NOFIX_STEPS, one frame a minute from `base`: [(step name, frame)]."""
    places = {"p0": NOFIX_ORIGIN, "unit": (NOFIX_ORIGIN[0] + 0.001, NOFIX_ORIGIN[1] + 0.001), "zero": (0.0, 0.0),
              "p2": (NOFIX_ORIGIN[0] + 0.003, NOFIX_ORIGIN[1] + 0.003)}
    out = []
    for n, (name, located, where, alarm_word, extra) in enumerate(NOFIX_STEPS):
        if extra and len(extra) == 3:
            data = (1).to_bytes(4, "big") + bytes([0x01, extra[1]]) + bytes(25)
            items = item(extra[0], data + bytes([extra[2]]) + bytes(15))
        else:
            items = adas_dsm_item(extra[0], extra[1], False) if extra else b""
        body = fix_body(base + dt.timedelta(minutes=n), *places[where], located=located, alarm_word=alarm_word,
                        speed_kmh=30.0 if located else 12.0 * (name == "sos"), items=items)
        out.append((name, build_frame(MSG_LOCATION, NOFIX_ALARMS_ID, n + 1, body)))
    return out


def nofix_trip_frames(base, kmh, terminal_id, with_alarm):
    """10 min parked, 16 fixes at `kmh` northward, 10 min parked, one fix a minute; with_alarm adds one
    no-fix SOS at 0,0 half a minute after the ninth moving fix."""
    step = kmh / 60 / 111.32  # degrees of latitude per minute
    lat, n, bodies = NOFIX_ORIGIN[0], 0, []
    for phase, count in (("parked", 10), ("moving", 16), ("parked", 10)):
        for k in range(count):
            if phase == "moving":
                lat += step
            when = base + dt.timedelta(minutes=n)
            bodies.append(fix_body(when, lat, NOFIX_ORIGIN[1], speed_kmh=kmh if phase == "moving" else 0.0))
            if with_alarm and phase == "moving" and k == 8:
                bodies.append(fix_body(when + dt.timedelta(seconds=30), 0.0, 0.0, located=False, alarm_word=1))
            n += 1
    return [build_frame(MSG_LOCATION, terminal_id, i + 1, body) for i, body in enumerate(bodies)]


def nofix_ids():
    return [NOFIX_ALARMS_ID] + [terminal_id for _, plain, alarm in NOFIX_TRIPS for terminal_id in (plain, alarm)]


def synthetic_frames():
    """name -> (terminal id, [frames])"""
    out = {}
    for name, terminal_id, _ in SYNTHETIC:
        if name == "register":
            frames = [build_frame(MSG_REGISTER, terminal_id, 1, registration_body())]
        elif name == "unregistered":
            frames = [
                build_frame(MSG_REGISTER, terminal_id, 1, registration_body()),
                build_frame(MSG_LOCATION, terminal_id, 2, location_body()),
            ]
        else:
            body = {
                "plain": lambda: location_body(),
                "adas": lambda: location_body(items=adas_dsm_item(0x64, 0x01, False)),
                "dsm": lambda: location_body(items=adas_dsm_item(0x65, 0x01, False)),
                "harsh": lambda: location_body(items=item(0x70, (1).to_bytes(4, "big") + b"\x00\x02")),
                "password": lambda: location_body(items=item(0x67, SYNTHETIC_PASSWORD_ITEM)),
                "sos": lambda: location_body(alarm_word=1),
                "label": lambda: location_body(items=adas_dsm_item(0x64, 0x05, True)),
                "adas_event": lambda: location_body(items=adas_dsm_item(0x64, 0x10, False)),
            }[name]()
            frames = [build_frame(MSG_LOCATION, terminal_id, 1, body)]
        out[name] = (terminal_id, frames)
    return out


def read_samples(path):
    """Every binary("...") frame of Traccar's Jt808ProtocolDecoderTest.java, after its sha256 is checked."""
    with open(path, "rb") as handle:
        raw = handle.read()
    if not hashlib.sha256(raw).hexdigest().startswith(SAMPLES_SHA256_PREFIX):
        raise ValueError("the samples file is not Jt808ProtocolDecoderTest.java @v6.15.3")
    text = raw.decode("utf-8")
    calls = re.findall(r'binary\(\s*((?:"[0-9a-fA-F]*"\s*\+?\s*)+)\)', text)
    return [bytes.fromhex("".join(re.findall(r'"([0-9a-fA-F]*)"', call))) for call in calls]


# ---------------------------------------------------------------------------- self-test


def self_test(samples_path):
    failures = []
    # 1. escaping round trip on every byte value and on the two special ones together
    blob = bytes(range(256)) + b"\x7e\x7d\x7e\x7d"
    restored, ok = unescape(escape(blob))
    if restored != blob or not ok or b"\x7e" in escape(blob):
        failures.append("escape round trip")
    # 2. every synthetic frame parses back to its id, message, length and checksum
    count = 0
    for name, (terminal_id, frames) in synthetic_frames().items():
        for frame in frames:
            count += 1
            parsed = parse_frame(frame)
            if not parsed or parsed["short"] or parsed["terminal_id"] != terminal_id:
                failures.append(f"synthetic {name}: id")
            elif not (parsed["checksum_ok"] and parsed["body_length_ok"] and parsed["escapes_ok"]):
                failures.append(f"synthetic {name}: checksum or length")
            elif frame != b"\x7e" + escape(parsed["inner"]) + b"\x7e":
                failures.append(f"synthetic {name}: re-encode")
    # 3. decodeId: an all-digit id is its hex dump; Luhn on the textbook vector 7992739871 -> 3
    if decode_id(bytes.fromhex("990000000101")) != "990000000101" or luhn(7992739871) != 3:
        failures.append("decode_id or luhn")
    # 4. concatenated responses split into frames
    two = build_frame(0x8001, "990000000102", 1, b"\x00\x01\x02\x00\x00") * 2
    if [parse_frame(f)["msg_id"] for f in split_frames(two)] != [0x8001, 0x8001]:
        failures.append("split")
    # 5. G342: every no-fix frame parses back, its status bit 1 says whether it is located, and its
    # coordinates and speed encode back (the body follows the 12-byte 2013 header)
    base = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)
    located = {step[0]: step[1] for step in NOFIX_STEPS}
    nofix = [(name, frame, located[name]) for name, frame in nofix_alarm_frames(base)]
    for kmh, plain, alarm in NOFIX_TRIPS:
        nofix += [("trip", frame, True) for frame in nofix_trip_frames(base, kmh, plain, False)]
        nofix += [("trip", frame, None) for frame in nofix_trip_frames(base, kmh, alarm, True)]
    for name, frame, want in nofix:
        parsed = parse_frame(frame)
        if not parsed or parsed["short"] or not (parsed["checksum_ok"] and parsed["body_length_ok"]):
            failures.append(f"nofix {name}: frame")
            continue
        body = parsed["inner"][12:-1]
        bit = bool(int.from_bytes(body[4:8], "big") & 0b10)
        if want is not None and bit != want:
            failures.append(f"nofix {name}: status bit 1")
        if bit and (int.from_bytes(body[8:12], "big") == 0 or int.from_bytes(body[18:20], "big") > 1000):
            failures.append(f"nofix {name}: coordinates or speed")
    _, plain, alarm = NOFIX_TRIPS[1]
    if len(nofix_trip_frames(base, 10.0, alarm, True)) != len(nofix_trip_frames(base, 10.0, plain, False)) + 1:
        failures.append("nofix trip pair: the alarm id must carry exactly one more frame")
    print(f"self-test synthetic_frames={count} failures={len(failures)}")
    print(f"self-test nofix_frames={len(nofix)}")
    if samples_path:
        frames = read_samples(samples_path)
        stats = {"frames": 0, "text": 0, "reencoded_equal": 0, "checksum_ok": 0, "bad_escapes": 0,
                 "short": 0, "body_length_ok": 0}
        for frame in [f for sample in frames for f in ([sample] if sample[:1] == b"(" else split_frames(sample))]:
            if frame[:1] == b"(":
                stats["text"] += 1
                continue
            stats["frames"] += 1
            parsed = parse_frame(frame)
            if parsed is None or parsed["short"]:
                stats["short"] += 1
                continue
            stats["checksum_ok"] += parsed["checksum_ok"]
            stats["body_length_ok"] += parsed["body_length_ok"]
            if not parsed["escapes_ok"]:
                stats["bad_escapes"] += 1
            elif b"\x7e" + escape(parsed["inner"]) + b"\x7e" == frame:
                stats["reencoded_equal"] += 1
        well_formed = stats["frames"] - stats["short"] - stats["bad_escapes"]
        print("self-test samples " + " ".join(f"{k}={v}" for k, v in stats.items()) + f" well_formed={well_formed}")
        if stats["reencoded_equal"] != well_formed or stats["frames"] == 0:
            failures.append("samples re-encode")
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


# ---------------------------------------------------------------------------- compose env


def compose_traccar_env(path):
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    start = lines.index("  traccar:")
    env = {}
    in_env = False
    for line in lines[start + 1:]:
        if re.match(r"^  [a-z]", line):
            break
        if line == "    environment:":
            in_env = True
            continue
        if in_env and re.match(r"^    [a-z]", line):
            in_env = False
        if not in_env:
            continue
        match = re.match(r'^      ([A-Z0-9_]+): (?:"([^"]*)"|([^\s#]+))', line)
        if match:
            if match.group(1) in env:
                raise ValueError(f"duplicate key in the compose: {match.group(1)}")
            env[match.group(1)] = match.group(2) if match.group(2) is not None else match.group(3)
    return env


def env_mode(args):
    env = compose_traccar_env(args.compose)
    keys = [k for k in env if k.endswith("_PORT")] + list(ENV_KEYS)
    missing = [k for k in ENV_KEYS if k not in env]
    if missing:
        print("missing in the compose: " + " ".join(missing), file=sys.stderr)
        return 1
    values = {k: env[k] for k in keys}
    for override in args.set or []:
        key, _, value = override.partition("=")
        if key not in values:
            print(f"--set names a key the compose does not hold: {key}", file=sys.stderr)
            return 2
        values[key] = value
    if args.bind_address and args.bind_address not in ("127.0.0.1", "::1"):
        print("--bind-address takes a loopback address only (§2a: never 0.0.0.0, never a wider bind)",
              file=sys.stderr)
        return 2
    for key in keys:
        print(f"{key}={values[key]}")
    if args.bind_address:
        open_protocols = [k[:-5] for k in keys if k.endswith("_PORT") and values[k] != "0"]
        if "TELTONIKA_PORT" not in values:
            open_protocols.append("TELTONIKA")  # on its compiled default (5027): the compose never names it
        for protocol in open_protocols:
            print(f"{protocol}_ADDRESS={args.bind_address}")
        print(f"WEB_ADDRESS={args.bind_address}")
        if args.web_port:
            print(f"WEB_PORT={args.web_port}")
    return 0


# ---------------------------------------------------------------------------- REST


class Api:
    def __init__(self, url):
        email = os.environ.get("TRACCAR_EMAIL")
        password = os.environ.get("TRACCAR_PASSWORD")
        if not email or not password:
            raise RuntimeError("set TRACCAR_EMAIL and TRACCAR_PASSWORD")
        self.url = url.rstrip("/")
        token = base64.b64encode(f"{email}:{password}".encode("utf-8")).decode("ascii")
        self.headers = {"Authorization": "Basic " + token, "Accept": "application/json"}

    def call(self, method, path, data=None):
        payload = json.dumps(data).encode("utf-8") if data is not None else None
        headers = dict(self.headers)
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.url + path, data=payload, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                text = response.read().decode("utf-8", "replace")
                return response.status, (json.loads(text) if text else None)
        except urllib.error.HTTPError as error:
            return error.code, None


def replay_ids(samples_path):
    ids = {terminal_id for name, terminal_id, _ in SYNTHETIC if name != "unregistered"}
    if samples_path:
        for sample in read_samples(samples_path):
            for frame in split_frames(sample):  # the ids the server reads, after its frame cut
                parsed = parse_frame(frame)
                if parsed and not parsed["short"]:
                    ids.add(parsed["terminal_id"])
    ids.discard(UNREGISTERED)
    return sorted(ids)


def last4_mode(args):
    synthetic = [terminal_id for name, terminal_id, _ in SYNTHETIC if name != "unregistered"]
    pool = replay_ids(args.samples)
    if getattr(args, "nofix", False):  # G342: the no-fix ids, checked against the replay set and each other
        synthetic = nofix_ids()
        pool = pool + synthetic
    counts = {}
    for terminal_id in pool:
        counts[terminal_id[-4:]] = counts.get(terminal_id[-4:], 0) + 1
    shared = sorted({t[-4:] for t in synthetic if counts.get(t[-4:], 0) != 1})
    if shared:
        print(f"last4: {len(shared)} synthetic last four(s) also end another id of the replay set; "
              "--apply would refuse them", file=sys.stderr)
        return 1
    for terminal_id in synthetic:
        print(terminal_id[-4:])
    return 0


def is_loopback_url(url):
    host = urllib.parse.urlsplit(url).hostname or ""
    return host in ("127.0.0.1", "localhost", "::1")


def register_mode(args):
    if not is_loopback_url(args.url):
        print("register writes to a loopback Traccar only (the offline replay); never production", file=sys.stderr)
        return 2
    api = Api(args.url)
    status, devices = api.call("GET", "/api/devices?all=true")
    if status != 200:
        print(f"device list: http {status}", file=sys.stderr)
        return 1
    have = {d.get("uniqueId") for d in devices}
    created = present = failed = 0
    if getattr(args, "nofix", False):  # G342: the no-fix ids only
        ids, prefix = nofix_ids(), "g342-nofix"
    else:
        ids, prefix = replay_ids(args.samples), "g339-proof"
    for n, terminal_id in enumerate(ids, 1):
        if terminal_id in have:
            present += 1
            continue
        status, _ = api.call("POST", "/api/devices", {"name": f"{prefix}-{n}", "uniqueId": terminal_id})
        if status == 200:
            created += 1
        else:
            failed += 1
    print(f"register created={created} present={present} failed={failed}")
    return 1 if failed else 0


def iso(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


LATENCY_ALARM_KEYS = ("alarm", "dmsAlarm", "adasAlarm")  # the alarm keys Traccar's jt808 decoder writes
LATENCY_CLOCK_S = (-5, 21600)  # outside: clock_suspect (WO G376 §3 Part A; GMT+8 against UTC reads near 28800)


def latency_lines(last4, positions):
    """G376 (D-529): the delay of each record, serverTime - deviceTime, by its first arrival. Counts and
    seconds only. Returns the three lines and the clock_suspect count."""
    rows = suspect = 0
    ignition = {True: 0, False: 0, None: 0}
    groups_all, groups_alarm = {}, {}
    for position in positions:
        if not position.get("deviceTime") or not position.get("serverTime"):
            continue
        rows += 1
        attrs = position.get("attributes") or {}
        state = attrs.get("ignition")
        ignition[state if isinstance(state, bool) else None] += 1
        delta = round((parse_time(position["serverTime"]) - parse_time(position["deviceTime"])).total_seconds())
        if not LATENCY_CLOCK_S[0] <= delta <= LATENCY_CLOCK_S[1]:
            suspect += 1
            continue
        key = (parse_time(position["deviceTime"]),) + tuple(attrs.get(k) for k in LATENCY_ALARM_KEYS)
        groups_all[key] = min(delta, groups_all.get(key, delta))
        if any(k in attrs for k in LATENCY_ALARM_KEYS):
            groups_alarm[key] = groups_all[key]

    def stats(delays):
        delays = sorted(delays)
        if not delays:
            return "first=0 min_s=- p50_s=- max_s=-"
        return f"first={len(delays)} min_s={delays[0]} p50_s={delays[(len(delays) - 1) // 2]} max_s={delays[-1]}"

    alarm = list(groups_alarm.values())
    lines = [
        f"latency last4={last4} rows={rows} groups={len(groups_all)} repeats={rows - suspect - len(groups_all)} "
        f"clock_suspect={suspect} ignition_on={ignition[True]} ignition_off={ignition[False]} "
        f"ignition_unknown={ignition[None]}",
        f"latency_alarm {stats(alarm)} within_10s={sum(1 for d in alarm if d <= 10)} "
        f"within_30s={sum(1 for d in alarm if d <= 30)}",
        f"latency_all {stats(groups_all.values())}",
    ]
    return lines, suspect


def read_mode(args):
    latency = getattr(args, "latency", False)
    if latency and not args.last4:
        print("read --latency needs --last4 NNNN (one device)", file=sys.stderr)
        return 2
    api = Api(args.url)
    now = dt.datetime.now(dt.timezone.utc)
    start = parse_time(args.from_) if args.from_ else now - dt.timedelta(hours=24)
    end = parse_time(args.to) if args.to else now + dt.timedelta(hours=24)
    window = "from=" + urllib.parse.quote(iso(start)) + "&to=" + urllib.parse.quote(iso(end))
    status, devices = api.call("GET", "/api/devices?all=true")
    if status != 200:
        print(f"device list: http {status}", file=sys.stderr)
        return 1
    if args.last4:
        devices = [d for d in devices if str(d.get("uniqueId", "")).endswith(args.last4)]
        if len(devices) != 1:
            print(f"--last4 matches {len(devices)} devices (one expected)", file=sys.stderr)
            return 1
    totals = {"devices": 0, "positions": 0, "password_positions": 0, "alarm_events": 0}
    by_key = {}
    dsm_rows = {}
    lines = []
    read_positions = []
    for device in sorted(devices, key=lambda d: str(d.get("uniqueId", ""))):
        device_id = device["id"]
        # Traccar windows /api/positions by fixTime, which the jt808 decoder sets to deviceTime: a late batch
        # lands in the window of the moment it describes (G376, WO §1b [5]).
        status, positions = api.call("GET", f"/api/positions?deviceId={device_id}&{window}")
        status_e, events = api.call("GET", f"/api/reports/events?deviceId={device_id}&type=alarm&{window}")
        if status != 200 or status_e != 200:
            print(f"read: http {status}/{status_e}", file=sys.stderr)
            return 1
        if not positions and not events:
            continue
        totals["devices"] += 1
        password = sum(1 for p in positions if "password" in (p.get("attributes") or {}))
        deltas = sorted(
            round((parse_time(p["fixTime"]) - parse_time(p["serverTime"])).total_seconds())
            for p in positions if p.get("fixTime") and p.get("serverTime")
        )
        keys = {}
        for event in events:
            key = (event.get("attributes") or {}).get("alarm", "?")
            keys[key] = keys.get(key, 0) + 1
            by_key[key] = by_key.get(key, 0) + 1
        protocols = sorted({p.get("protocol", "?") for p in positions})
        totals["positions"] += len(positions)
        read_positions.extend(positions)
        if getattr(args, "dsm", False):
            for position in positions:
                attrs = position.get("attributes") or {}
                code = attrs.get("dmsAlarm")
                if not isinstance(code, int) or isinstance(code, bool) or not 0 <= code <= 255:
                    continue
                label = attrs.get("alarmLabel")
                label_byte = int(label[:2], 16) if isinstance(label, str) and re.fullmatch(r"[0-9a-fA-F]{2}", label[:2]) else None
                key = code, label_byte, position.get("valid") is True
                dsm_rows[key] = dsm_rows.get(key, 0) + 1
        totals["password_positions"] += password
        totals["alarm_events"] += len(events)
        delta_text = ",".join(str(d) for d in deltas) if len(deltas) <= 5 else f"{deltas[0]}..{deltas[-1]}"
        lines.append(
            f"device last4={str(device.get('uniqueId', ''))[-4:]} protocol={'/'.join(protocols) or '-'} "
            f"positions={len(positions)} password={password} "
            f"alarms={','.join(f'{k}:{v}' for k, v in sorted(keys.items())) or '-'} "
            f"fix_minus_server_s={delta_text or '-'}"
        )
    print(" ".join(f"{k}={v}" for k, v in totals.items()))
    print("alarm_events_by_key " + (" ".join(f"{k}={v}" for k, v in sorted(by_key.items())) or "-"))
    for line in lines:
        print(line)
    if getattr(args, "dsm", False):
        print(f"dsm_rows rows={sum(dsm_rows.values())}")
        for (code, label, valid), count in sorted(dsm_rows.items(), key=lambda kv: (kv[0][0], -1 if kv[0][1] is None else kv[0][1], kv[0][2])):
            label_text = f"0x{label:02X}" if label is not None else "-"
            print(f"dsm_row code=0x{code:02X} label={label_text} valid={str(valid).lower()} rows={count}")
    if latency:
        latency_out, suspect = latency_lines(args.last4[-4:], read_positions)
        for line in latency_out:
            print(line)
        if suspect:
            return 1
    return 0


# ---------------------------------------------------------------------------- replay


def exchange(host, port, frames, wait):
    """Send frames on one connection; after each, collect the downlink ids for `wait` seconds of quiet."""
    replies = []
    with socket.create_connection((host, port), timeout=5) as sock:
        for frame in frames:
            sock.sendall(frame)
            data = b""
            deadline = time.monotonic() + max(wait * 4, 2.0)
            sock.settimeout(wait)
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
            ids = []
            for reply in split_frames(data):
                parsed = parse_frame(reply)
                ids.append(parsed["msg_id"] if parsed and not parsed["short"] else -1)
            if data and not ids:
                ids.append(-2)  # a reply that is not a JT/T 808 frame (the `(`-text path)
            replies.append(ids)
    return replies


def fmt_ids(ids):
    return ",".join("text" if i == -2 else ("bad" if i == -1 else f"0x{i:04X}") for i in ids) or "none"


def send_and_settle(api, host, port, device_id, frames, window, wait, settle, timeout=180.0):
    """Send the frames on one connection, keep it open until the device's stored row count has not changed
    for `settle` seconds (Traccar stores asynchronously), close it; return the stored rows."""
    rows = []
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(wait)
        for frame in frames:
            sock.sendall(frame)
            try:
                sock.recv(65536)  # the 0x8001 acknowledgement; its id is the replay mode's business
            except socket.timeout:
                pass
        deadline = time.monotonic() + timeout
        count, since = -1, time.monotonic()
        while time.monotonic() < deadline:
            status, rows = api.call("GET", f"/api/positions?deviceId={device_id}&{window}")
            if status != 200:
                raise RuntimeError("positions read failed")
            if len(rows) != count:
                count, since = len(rows), time.monotonic()
            elif time.monotonic() - since >= settle:
                break
            time.sleep(0.5)
    return rows


def nofix_window(start, end):
    return "from=" + urllib.parse.quote(iso(start)) + "&to=" + urllib.parse.quote(iso(end))


def nofix_replay(args):
    """G342 (D-488): the no-fix alarm sequence and the trip pairs, against a loopback proof Traccar whose
    no-fix ids are registered (register --nofix) and hold no position yet. Counts and booleans only."""
    if not is_loopback_url(args.url):
        print("replay --nofix reads a loopback Traccar only (the offline proof); never production", file=sys.stderr)
        return 2
    api = Api(args.url)
    status, devices = api.call("GET", "/api/devices?all=true")
    if status != 200:
        print(f"device list: http {status}", file=sys.stderr)
        return 1
    ids = {d.get("uniqueId"): d.get("id") for d in devices}
    if any(terminal_id not in ids for terminal_id in nofix_ids()):
        print("replay --nofix: the no-fix ids are not registered; run register --nofix first", file=sys.stderr)
        return 1
    now = dt.datetime.now(dt.timezone.utc).replace(second=0, microsecond=0)
    wide = nofix_window(now - dt.timedelta(days=30), now + dt.timedelta(days=1))
    for terminal_id in nofix_ids():
        status, rows = api.call("GET", f"/api/positions?deviceId={ids[terminal_id]}&{wide}")
        if status != 200 or rows:
            print("replay --nofix needs a fresh proof Traccar: a no-fix id already holds positions",
                  file=sys.stderr)
            return 2
    expect = NOFIX_EXPECT[args.nofix]
    ok_steps = 0

    # 1. the alarm sequence, one frame a minute from an hour ago
    base = now - dt.timedelta(minutes=60)
    frames = nofix_alarm_frames(base)
    device_id = ids[NOFIX_ALARMS_ID]
    window = nofix_window(base - dt.timedelta(minutes=5), now)
    rows = send_and_settle(api, args.host, args.port, device_id, [f for _, f in frames], window, args.wait, args.settle)
    status, events = api.call("GET", f"/api/reports/events?deviceId={device_id}&type=alarm&{window}")
    if status != 200:
        print(f"events read: http {status}", file=sys.stderr)
        return 1
    origin = next((r for r in rows if r.get("valid") is True
                   and abs(r.get("latitude", 0) - NOFIX_ORIGIN[0]) < 1e-6), None)
    for n, (name, _) in enumerate(frames):
        stamp = (base + dt.timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%S")
        mine = [r for r in rows if str(r.get("deviceTime", "")).startswith(stamp)]
        invalid = [r for r in mine if r.get("valid") is not True]
        keys = sorted((e.get("attributes") or {}).get("alarm", "?") for e in events
                      if str(e.get("eventTime", "")).startswith(stamp))
        at_last = all(origin is not None and r.get("latitude") == origin.get("latitude")
                      and r.get("longitude") == origin.get("longitude") for r in invalid) if invalid else None
        speed_zero = all(r.get("speed") == 0 for r in invalid) if invalid else None
        want_rows, want_invalid, want_keys = expect[name]
        ok = (len(mine), len(invalid), ",".join(keys)) == (want_rows, want_invalid, want_keys)
        ok = ok and at_last is not False and speed_zero is not False
        ok_steps += ok

        def flag(value):
            return "-" if value is None else str(value).lower()
        print(f"nofix step={name} rows={len(mine)} invalid={len(invalid)} at_last_fix={flag(at_last)} "
              f"speed_zero={flag(speed_zero)} alarms={','.join(keys) or '-'} "
              f"expect={want_rows}/{want_invalid}/{want_keys or '-'} ok={str(ok).lower()}")

    # 2. the trip pairs: the same route with and without one no-fix SOS row
    base = now - dt.timedelta(hours=4)
    window = nofix_window(base - dt.timedelta(minutes=5), base + dt.timedelta(hours=2))
    ok_pairs = 0
    crawl = []
    for kmh, plain, alarm in NOFIX_TRIPS:
        reads = []
        for terminal_id, with_alarm in ((plain, False), (alarm, True)):
            device_id = ids[terminal_id]
            send_and_settle(api, args.host, args.port, device_id,
                            nofix_trip_frames(base, kmh, terminal_id, with_alarm), window, args.wait, args.settle)
            got = {}
            for report in ("trips", "stops", "summary"):
                status, got[report] = api.call("GET", f"/api/reports/{report}?deviceId={device_id}&{window}")
                if status != 200 or not isinstance(got[report], list):
                    print(f"{report} read: http {status}", file=sys.stderr)
                    return 1
            reads.append((
                [(t.get("startTime"), t.get("endTime"), round(t.get("distance", 0))) for t in got["trips"]],
                len(got["stops"]),
                round(sum(row.get("distance", 0) for row in got["summary"])),
            ))
        (trips_a, stops_a, distance_a), (trips_b, stops_b, distance_b) = reads
        equal = (trips_a == trips_b, stops_a == stops_b, distance_a == distance_b)
        asserted = kmh in NOFIX_ASSERTED_KMH
        ok = all(equal) and len(trips_a) == 1
        if asserted:
            ok_pairs += ok
        else:
            crawl.append(all(equal))
        print(f"nofix trips speed_kmh={kmh:g} plain_trips={len(trips_a)} alarm_trips={len(trips_b)} "
              f"trips_equal={str(equal[0]).lower()} stops_equal={str(equal[1]).lower()} "
              f"distance_equal={str(equal[2]).lower()} asserted={str(asserted).lower()}"
              + (f" ok={str(ok).lower()}" if asserted else " (reported: the crawl band, WO G342 §1c D5)"))
    print(f"nofix expect={args.nofix} steps_ok={ok_steps}/{len(NOFIX_STEPS)} "
          f"pairs_ok={ok_pairs}/{len(NOFIX_ASSERTED_KMH)} crawl_equal={str(all(crawl)).lower()}")
    return 0 if ok_steps == len(NOFIX_STEPS) and ok_pairs == len(NOFIX_ASSERTED_KMH) else 1


def replay_mode(args):
    if getattr(args, "nofix", None):
        return nofix_replay(args)
    names = args.only or [name for name, _, _ in SYNTHETIC]
    totals = {}
    for name in names:
        terminal_id, frames = synthetic_frames()[name]  # built now: the frame's clock is the send time
        replies = exchange(args.host, args.port, frames, args.wait)
        for ids in replies:
            for i in ids:
                totals[i] = totals.get(i, 0) + 1
        print(f"frame={name} last4={terminal_id[-4:]} frames={len(frames)} "
              f"downlinks={';'.join(fmt_ids(ids) for ids in replies)}")
    sample_frames = sample_downlinks = 0
    if args.samples:
        samples = read_samples(args.samples)
        for sample in samples:  # one connection per sample string: a raw 0x7E inside one cannot shift the next
            for ids in exchange(args.host, args.port, [sample], args.wait):
                sample_frames += 1
                for i in ids:
                    sample_downlinks += 1
                    totals[i] = totals.get(i, 0) + 1
        print(f"samples strings={sample_frames} downlinks={sample_downlinks}")
    print("downlink_ids " + (" ".join(f"{fmt_ids([k])}={v}" for k, v in sorted(totals.items())) or "none"))
    allowed = DOWNLINKS_EXPECTED | set(args.allow_downlink or [])
    unexpected = {k: v for k, v in totals.items() if k not in allowed}
    print(f"downlinks_unexpected={sum(unexpected.values())}")
    return 1 if unexpected else 0


# ---------------------------------------------------------------------------- log, compare


LOG_FRAME = re.compile(r"\[T[0-9a-f]+: (\w+) ([<>]) [^\]]*\] ([0-9a-f]+)")
LOG_SESSION = re.compile(r"\[(T[0-9a-f]+): jt808 < ")
LOG_UNKNOWN = re.compile(r"Unknown device - ([^()]+?) \(")
LOG_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ")  # Log.java's line grammar
MAX_SESSION_TAIL = 64 * 1024  # G355: bound an incomplete frame retained across log lines.


def log_clock(text):
    """A time on the log's own clock, `YYYY-MM-DD HH:MM:SS` (what `date '+%F %T'` prints in the traccar
    container); a `T` separator and a trailing `Z` are accepted. Naive on purpose: the log's lines carry no
    zone, so both sides are read on the one clock."""
    return dt.datetime.strptime(text.strip().replace("T", " ").rstrip("Z"), "%Y-%m-%d %H:%M:%S")


def stdin_text():
    data = sys.stdin.buffer.read()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


class BadTimestamp(ValueError):
    """A stamped log line whose leading time is not a real time (`2026-13-40 25:61:00`)."""

    def __init__(self, number):
        super().__init__(number)
        self.number = number


def line_time(line, number=0):
    """The line's leading time on the log's clock, None for a line with no leading time; a leading time
    that is not a real time raises BadTimestamp with the stdin line number."""
    match = LOG_TIME.match(line)
    if not match:
        return None
    try:
        return log_clock(match.group(1))
    except ValueError:
        raise BadTimestamp(number) from None


def unknown_id(line):
    """The terminal id of one `Unknown device` line, or None. Traccar lists the id as sent and its form
    without leading zeros (Jt808ProtocolDecoder.java:360-366): one id, kept in its longer form."""
    match = LOG_UNKNOWN.search(line)
    tokens = [token for token in match.group(1).split() if token.isdigit()] if match else []
    return max(tokens, key=len) if tokens else None


def dsm_items(body):
    """Return camera items from one location body: (code, label's first byte, flag, level, the 16 label
    bytes or None), the label in memory only; None means a truncated item."""
    if len(body) < 28:
        return None
    found = []
    offset = 28
    while offset < len(body):
        if offset + 2 > len(body):
            return None
        item_id, length = body[offset:offset + 2]
        offset += 2
        if offset + length > len(body):
            return None
        data = body[offset:offset + length]
        if item_id == 0x65:
            if len(data) < 7:
                return None
            label = bytes(data[-16:]) if len(data) >= 47 else None
            found.append((data[5], label[0] if label else None, data[4], data[6], label))
        offset += length
    return found


def frame_dsm_items(parsed):
    """Return camera items in a single or batch location frame; None means malformed structure."""
    body = parsed["inner"][len(parsed["inner"]) - parsed["body_length"] - 1:-1]
    if parsed["msg_id"] == 0x0200:
        return dsm_items(body)
    if parsed["msg_id"] != 0x0704:
        return []
    if len(body) < 3:
        return None
    count = int.from_bytes(body[:2], "big")
    offset = 3
    found = []
    for _ in range(count):
        if offset + 2 > len(body):
            return None
        length = int.from_bytes(body[offset:offset + 2], "big")
        offset += 2
        if offset + length > len(body):
            return None
        items = dsm_items(body[offset:offset + length])
        if items is None:
            return None
        found.extend(items)
        offset += length
    return found if offset == len(body) else None


def log_mode(args):
    text = stdin_text()
    since = getattr(args, "since", None)
    errors = 0
    inbound = {}
    outbound = {}
    unknown = {}
    sessions = {}
    dsm_frames = {0x0200: 0, 0x0704: 0}
    dsm_bad = 0
    dsm_counts = {}
    dsm_labels = []  # (terminal id, the 16 label bytes, flag), in arrival order; never printed
    for number, line in enumerate(text.splitlines(), 1):
        if since is not None:
            when = line_time(line, number)
            if when is None or when < since:
                continue
        if "Attribute computation error" in line:
            errors += 1
        match = LOG_FRAME.search(line)
        if match and match.group(1) == "jt808" and match.group(3).startswith("7e"):
            for frame in split_frames(bytes.fromhex(match.group(3)[: len(match.group(3)) // 2 * 2])):
                parsed = parse_frame(frame)
                if parsed and not parsed["short"]:
                    table = inbound if match.group(2) == "<" else outbound
                    table[parsed["msg_id"]] = table.get(parsed["msg_id"], 0) + 1
        if getattr(args, "dsm", False) and match and match.group(1) == "jt808" and match.group(2) == "<":
            session = LOG_SESSION.search(line)
            if session:
                stream = sessions.get(session.group(1), b"") + bytes.fromhex(match.group(3)[:len(match.group(3)) // 2 * 2])
                start = stream.find(b"\x7e")
                stream = stream[start:] if start >= 0 else b""
                frames = split_frames(stream)
                for frame in frames:
                    parsed = parse_frame(frame)
                    if parsed is not None and not parsed["short"] and parsed["msg_id"] in dsm_frames:
                        dsm_frames[parsed["msg_id"]] += 1
                    if parsed is None or parsed["short"] or not all((parsed["escapes_ok"], parsed["checksum_ok"], parsed["body_length_ok"])):
                        dsm_bad += 1
                        continue
                    if parsed["msg_id"] not in dsm_frames:
                        continue
                    items = frame_dsm_items(parsed)
                    if items is None:
                        dsm_bad += 1
                        continue
                    for code, first, flag, level, label in items:
                        key = (code, first, flag, level)
                        dsm_counts[key] = dsm_counts.get(key, 0) + 1
                        if label is not None:
                            dsm_labels.append((parsed["terminal_id"], label, flag))
                tail = stream[stream.rfind(frames[-1]) + len(frames[-1]):] if frames else stream
                if len(tail) > MAX_SESSION_TAIL:
                    sessions.pop(session.group(1), None)
                    dsm_bad += 1
                else:
                    sessions[session.group(1)] = tail
        match = LOG_UNKNOWN.search(line)
        if match:
            for identifier in match.group(1).split():
                if identifier.isdigit():
                    unknown[identifier] = unknown.get(identifier, 0) + 1
    print(f"attribute_computation_errors={errors}")
    print("jt808_in " + (" ".join(f"0x{k:04X}={v}" for k, v in sorted(inbound.items())) or "none"))
    print("jt808_out " + (" ".join(f"0x{k:04X}={v}" for k, v in sorted(outbound.items())) or "none"))
    print(f"unknown_ids={len(unknown)}")
    for identifier, count in sorted(unknown.items(), key=lambda kv: kv[0][-4:]):
        print(f"unknown digits={len(identifier)} last4={identifier[-4:]} lines={count}")
    if getattr(args, "dsm", False):
        print(f"dsm_in frames_0200={dsm_frames[0x0200]} frames_0704={dsm_frames[0x0704]} "
              f"frames_bad={dsm_bad} items={sum(dsm_counts.values())}")
        for (code, label, flag, level), count in sorted(dsm_counts.items(), key=lambda kv: (kv[0][0], -1 if kv[0][1] is None else kv[0][1], kv[0][2], kv[0][3])):
            label_text = f"0x{label:02X}" if label is not None else "-"
            print(f"dsm code=0x{code:02X} label={label_text} flag=0x{flag:02X} level=0x{level:02X} items={count}")
        started, end_after_start = set(), 0
        for terminal_id, label, flag in dsm_labels:
            if flag == 0x02 and (terminal_id, label) in started:
                end_after_start += 1
            if flag == 0x01:
                started.add((terminal_id, label))
        distinct = len({(terminal_id, label) for terminal_id, label, _ in dsm_labels})
        time_zero = sum(1 for _, label, _ in dsm_labels if not any(label[7:13]))
        print(f"dsm_labels labelled={len(dsm_labels)} distinct={distinct} time_zero={time_zero} "
              f"end_after_start={end_after_start}")
    return 0


def candidate_mode(args):
    """The identity step: the frame's terminal id comes only from an id first seen after the camera's
    power-on whose lines stop when it is powered off, and only when exactly one id does."""
    if args.off <= args.on or args.settle < 0:
        print("candidate: --off must be after --on, and --settle at least 0", file=sys.stderr)
        return 2
    settle_end = args.off + dt.timedelta(seconds=args.settle)
    first_line = last_line = None
    seen = {}  # the id without leading zeros -> [first time, last time, the id in its longer form]
    for number, line in enumerate(stdin_text().splitlines(), 1):
        when = line_time(line, number)
        if when is None:
            continue
        first_line = when if first_line is None else min(first_line, when)
        last_line = when if last_line is None else max(last_line, when)
        identifier = unknown_id(line)
        if identifier is None:
            continue
        record = seen.setdefault(identifier.lstrip("0") or "0", [when, when, identifier])
        record[0], record[1] = min(record[0], when), max(record[1], when)
        if len(identifier) > len(record[2]):
            record[2] = identifier
    covered = first_line is not None and first_line < args.on and last_line >= settle_end
    before_on = sum(1 for first, _, _ in seen.values() if first < args.on)
    after_settle = sum(1 for first, last, _ in seen.values() if first >= args.on and last > settle_end)
    candidates = [identifier for first, last, identifier in seen.values()
                  if args.on <= first <= args.off and last <= settle_end]
    print(f"candidate unknown_ids={len(seen)} seen_before_on={before_on} seen_after_settle={after_settle} "
          f"candidates={len(candidates)} log_covers_window={str(covered).lower()}", file=sys.stderr)
    if not covered:
        print("STOP: the log does not start before --on or does not reach --off plus --settle; "
              "read the rotated file too, or wait and read again", file=sys.stderr)
        return 1
    if len(candidates) != 1:
        print("STOP: exactly one candidate is required; no row edit", file=sys.stderr)
        return 1
    if not args.to_pipe:
        print("candidate writes the id only with --to-pipe (a pipe into `compare`); no id written",
              file=sys.stderr)
        return 2
    if sys.stdout.isatty():
        print("candidate writes the id to a pipe only (into `compare`), never to a terminal", file=sys.stderr)
        return 2
    print(f"candidate digits={len(candidates[0])} last4={candidates[0][-4:]}", file=sys.stderr)
    print(candidates[0])
    return 0


def compare_mode(_args):
    lines = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]
    if len(lines) != 2 or not all(re.fullmatch(r"[0-9]{4,20}", line) for line in lines):
        print("compare reads exactly two lines of 4 to 20 digits on stdin", file=sys.stderr)
        return 2
    frame_id, unique_id = lines
    equal = unique_id in (frame_id, frame_id.lstrip("0"))
    print(f"equal={str(equal).lower()} digits={len(frame_id)}/{len(unique_id)} "
          f"last4={frame_id[-4:]}/{unique_id[-4:]}")
    return 0


# ---------------------------------------------------------------------------- main


def main(argv):
    if argv[:1] == ["--self-test"]:
        samples = None
        if len(argv) == 3 and argv[1] == "--samples":
            samples = argv[2]
        elif len(argv) != 1:
            print("usage: --self-test [--samples FILE]", file=sys.stderr)
            return 2
        try:
            return self_test(samples)
        except (OSError, ValueError) as error:
            print(f"self-test: {error}" if isinstance(error, ValueError) else "self-test: cannot read the samples file",
                  file=sys.stderr)
            return 1
    parser = argparse.ArgumentParser(prog="jt808-proof.py")
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("env")
    p.add_argument("--compose", required=True)
    p.add_argument("--set", action="append")
    p.add_argument("--bind-address")
    p.add_argument("--web-port")
    p = sub.add_parser("register")
    p.add_argument("--url", required=True)
    p.add_argument("--samples")
    p.add_argument("--nofix", action="store_true")
    p = sub.add_parser("replay")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5020)
    p.add_argument("--samples")
    p.add_argument("--only", action="append", choices=[name for name, _, _ in SYNTHETIC])
    p.add_argument("--wait", type=float, default=0.8)
    p.add_argument("--allow-downlink", action="append", type=lambda text: int(text, 16))
    p.add_argument("--nofix", choices=sorted(NOFIX_EXPECT))
    p.add_argument("--url", default=os.environ.get("TRACCAR_URL", "http://127.0.0.1:8082"))
    p.add_argument("--settle", type=float, default=5.0)
    p = sub.add_parser("last4")
    p.add_argument("--samples")
    p.add_argument("--nofix", action="store_true")
    p = sub.add_parser("read")
    p.add_argument("--url", default=os.environ.get("TRACCAR_URL", "http://traccar:8082"))
    p.add_argument("--last4")
    p.add_argument("--from", dest="from_")
    p.add_argument("--to")
    p.add_argument("--dsm", action="store_true")
    p.add_argument("--latency", action="store_true")
    p = sub.add_parser("log")
    p.add_argument("--since", type=log_clock)
    p.add_argument("--dsm", action="store_true")
    p = sub.add_parser("candidate")
    p.add_argument("--on", type=log_clock, required=True)
    p.add_argument("--off", type=log_clock, required=True)
    p.add_argument("--settle", type=int, default=120)
    p.add_argument("--to-pipe", action="store_true")
    sub.add_parser("compare")
    args = parser.parse_args(argv)
    if args.mode in ("replay",) and args.host not in ("127.0.0.1", "localhost", "::1"):
        print("replay sends to a loopback host only (the offline replay); production is read, never sent to",
              file=sys.stderr)
        return 2
    handler = {"env": env_mode, "register": register_mode, "replay": replay_mode, "last4": last4_mode, "read": read_mode,
               "log": log_mode, "candidate": candidate_mode, "compare": compare_mode}[args.mode]
    try:
        return handler(args)
    except BadTimestamp as error:
        print(f"{args.mode}: stdin line {error.number}: field time (the line's leading YYYY-MM-DD HH:MM:SS) "
              "is not a real time", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, KeyError, AttributeError, TypeError) as error:
        print(f"{args.mode}: {type(error).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

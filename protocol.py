"""Authenticated UART framing protocol with explicit typed FSM, resync, timeout, and replay protection.

Wire Frame Specification (Big-Endian):
+------------+---------------+-------------+-------------+---------------+-------------------+
| Field      | Size (bytes)  | Endianness  | Range       | Covered by MAC| Description       |
+------------+---------------+-------------+-------------+---------------+-------------------+
| start      | 1             | N/A         | 0xAA        | No            | Sync start byte   |
| session_id | 4             | Big-Endian  | 0..2^32-1   | Yes           | Boot session ID   |
| length     | 2             | Big-Endian  | 0..256      | Yes           | Payload byte len  |
| seq        | 4             | Big-Endian  | 0..2^32-1   | Yes           | Monotonic counter |
| payload    | 0..256        | Raw bytes   | arbitrary   | Yes           | Frame payload     |
| tag        | 16            | Raw bytes   | HMAC[:16]   | N/A           | HMAC-SHA256[:16]  |
+------------+---------------+-------------+-------------+---------------+-------------------+
"""

import hashlib
import hmac
import struct
from enum import Enum, auto

START_BYTE = 0xAA
MAX_PAYLOAD = 256
HEADER_BODY_LEN = 10  # session_id(4) + length(2) + seq(4)
TAG_LEN = 16


class ParserState(Enum):
    WAIT_START = auto()
    READ_HEADER = auto()
    READ_PAYLOAD = auto()
    READ_TAG = auto()


ALLOWED_TRANSITIONS: dict[ParserState, frozenset[ParserState]] = {
    ParserState.WAIT_START: frozenset({ParserState.WAIT_START, ParserState.READ_HEADER}),
    ParserState.READ_HEADER: frozenset({ParserState.WAIT_START, ParserState.READ_PAYLOAD, ParserState.READ_TAG}),
    ParserState.READ_PAYLOAD: frozenset({ParserState.WAIT_START, ParserState.READ_TAG}),
    ParserState.READ_TAG: frozenset({ParserState.WAIT_START}),
}


def compute_tag(key: bytes, header_and_payload: bytes) -> bytes:
    return hmac.new(key, header_and_payload, hashlib.sha256).digest()[:TAG_LEN]


def encode_frame(seq: int, payload: bytes, key: bytes, session_id: int = 0) -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("Payload exceeds MAX_PAYLOAD")
    if not (0 <= seq <= 0xFFFFFFFF):
        raise ValueError("Sequence number must fit in uint32")
    if not (0 <= session_id <= 0xFFFFFFFF):
        raise ValueError("Session ID must fit in uint32")
    if not key:
        raise ValueError("Key must not be empty")

    body = struct.pack(">IHI", session_id, len(payload), seq) + payload
    tag = compute_tag(key, body)
    return bytes([START_BYTE]) + body + tag


def decode_frame(raw: bytes, key: bytes, expected_session: int = 0) -> tuple[int, bytes]:
    """Stateless single-frame decoder on a plain buffer."""
    min_len = 1 + HEADER_BODY_LEN + TAG_LEN
    if len(raw) < min_len or raw[0] != START_BYTE:
        raise ValueError("Invalid or truncated frame")
    session_id, length, seq = struct.unpack(">IHI", raw[1 : 1 + HEADER_BODY_LEN])
    if length > MAX_PAYLOAD or len(raw) != min_len + length:
        raise ValueError("Invalid frame length")
    body = raw[1 : 1 + HEADER_BODY_LEN + length]
    tag = raw[1 + HEADER_BODY_LEN + length :]
    if not hmac.compare_digest(tag, compute_tag(key, body)):
        raise ValueError("MAC verification failed")
    if session_id != expected_session:
        raise ValueError("Session ID mismatch")
    return seq, raw[1 + HEADER_BODY_LEN : 1 + HEADER_BODY_LEN + length]


class ParserFSM:
    """Byte-wise authenticated UART parser FSM with timeout reset and false-start resync."""

    def __init__(self, key: bytes, session_id: int = 0, timeout_ms: float = 100.0) -> None:
        if not key:
            raise ValueError("Key must not be empty")
        self._key = bytearray(key)
        self.session_id = session_id
        self.timeout_ms = timeout_ms
        self.last_seq: int = -1
        self.state: ParserState = ParserState.WAIT_START
        self._expected_payload_len: int = 0
        self._buf = bytearray()
        self._last_byte_ms: float | None = None

    def _transition(self, next_state: ParserState) -> None:
        if next_state not in ALLOWED_TRANSITIONS[self.state]:
            raise RuntimeError(f"Illegal FSM transition: {self.state} -> {next_state}")
        self.state = next_state

    def reset_frame(self) -> None:
        self._transition(ParserState.WAIT_START)
        self._expected_payload_len = 0
        self._buf.clear()

    def start_new_session(self, new_session_id: int) -> None:
        if not (0 <= new_session_id <= 0xFFFFFFFF):
            raise ValueError("Session ID must fit in uint32")
        self.session_id = new_session_id
        self.last_seq = -1
        self.reset_frame()

    def close(self) -> None:
        for i in range(len(self._key)):
            self._key[i] = 0
        self.reset_frame()

    def feed_bytes(self, data: bytes, now_ms: float | None = None) -> list[tuple[int, bytes]]:
        frames: list[tuple[int, bytes]] = []
        for b in data:
            frames.extend(self._feed_byte_all(b, now_ms=now_ms))
        return frames

    def feed_byte(self, b: int, now_ms: float | None = None) -> tuple[int, bytes] | None:
        out = self._feed_byte_all(b, now_ms=now_ms)
        return out[0] if out else None

    def _resync_from_rejected(self, rejected_body_and_tag: bytes, now_ms: float | None) -> list[tuple[int, bytes]]:
        """If a noise 0xAA triggered a false frame, replay buffered bytes starting at next 0xAA."""
        pos = rejected_body_and_tag.find(START_BYTE)
        if pos == -1:
            return []
        recovered: list[tuple[int, bytes]] = []
        for byte_val in rejected_body_and_tag[pos:]:
            recovered.extend(self._feed_byte_all(byte_val, now_ms=now_ms))
        return recovered

    def _feed_byte_all(self, b: int, now_ms: float | None = None) -> list[tuple[int, bytes]]:
        if not (0 <= b <= 0xFF):
            raise ValueError("Byte out of range 0..255")

        if (
            now_ms is not None
            and self._last_byte_ms is not None
            and self.state != ParserState.WAIT_START
            and (now_ms - self._last_byte_ms) > self.timeout_ms
        ):
            self.reset_frame()
        if now_ms is not None:
            self._last_byte_ms = now_ms

        if self.state == ParserState.WAIT_START:
            if b == START_BYTE:
                self._buf.clear()
                self._transition(ParserState.READ_HEADER)
            return []

        if self.state == ParserState.READ_HEADER:
            self._buf.append(b)
            if len(self._buf) == HEADER_BODY_LEN:
                _sess, length, _seq = struct.unpack(">IHI", self._buf)
                if length > MAX_PAYLOAD:
                    salvage = bytes(self._buf)
                    self.reset_frame()
                    return self._resync_from_rejected(salvage, now_ms)
                self._expected_payload_len = length
                if length == 0:
                    self._transition(ParserState.READ_TAG)
                else:
                    self._transition(ParserState.READ_PAYLOAD)
            return []

        if self.state == ParserState.READ_PAYLOAD:
            self._buf.append(b)
            if len(self._buf) == HEADER_BODY_LEN + self._expected_payload_len:
                self._transition(ParserState.READ_TAG)
            return []

        if self.state == ParserState.READ_TAG:
            self._buf.append(b)
            total_needed = HEADER_BODY_LEN + self._expected_payload_len + TAG_LEN
            if len(self._buf) == total_needed:
                raw_captured = bytes(self._buf)
                body_end = HEADER_BODY_LEN + self._expected_payload_len
                frame_body = raw_captured[:body_end]
                tag = raw_captured[body_end:]
                self.reset_frame()

                expected_tag = compute_tag(bytes(self._key), frame_body)
                if not hmac.compare_digest(tag, expected_tag):
                    return self._resync_from_rejected(raw_captured, now_ms)

                sess, _length, seq = struct.unpack(">IHI", frame_body[:HEADER_BODY_LEN])
                if sess != self.session_id or seq <= self.last_seq:
                    return []

                self.last_seq = seq
                return [(seq, frame_body[HEADER_BODY_LEN:])]

        return []

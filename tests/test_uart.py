"""Tests for Authenticated UART Protocol."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "host"))

from protocol import ParserFSM, decode_frame, encode_frame
from tool import run_mutation_fuzz

KEY = b"shared-uart-secret-key-32-bytes!"


def test_encode_decode_roundtrip_and_bounds():
    raw = encode_frame(1, b"ping", KEY, session_id=42)
    assert decode_frame(raw, KEY, expected_session=42) == (1, b"ping")

    with pytest.raises(ValueError):
        encode_frame(1, b"x" * 257, KEY)
    with pytest.raises(ValueError):
        decode_frame(raw[:-2], KEY, expected_session=42)


def test_garbage_resync_including_false_start_byte_and_timeout():
    fsm = ParserFSM(KEY, session_id=7, timeout_ms=50.0)
    f1 = encode_frame(1, b"hello", KEY, session_id=7)
    f2 = encode_frame(2, b"world", KEY, session_id=7)

    # Inject a false 0xAA start byte with plausible small length (0x00, 0x10) right before f1!
    tricky_noise = b"\x00\xff\xAA\x00\x00\x00\x07\x00\x10\x99"
    stream = tricky_noise + f1 + b"\xAA\xFF\xFF" + f2
    assert fsm.feed_bytes(stream, now_ms=10.0) == [(1, b"hello"), (2, b"world")]

    # Partial stuck frame at t=100ms, followed by valid frame after timeout at t=200ms
    fsm.feed_bytes(b"\xAA\x00\x00", now_ms=100.0)
    f3 = encode_frame(3, b"after_timeout", KEY, session_id=7)
    assert fsm.feed_bytes(f3, now_ms=200.0) == [(3, b"after_timeout")]
    fsm.close()


def test_tamper_replay_and_session_reboot_protection():
    fsm = ParserFSM(KEY, session_id=100)
    f1 = encode_frame(1, b"cmd:open", KEY, session_id=100)
    assert fsm.feed_bytes(f1) == [(1, b"cmd:open")]

    # Replay of seq 1 rejected
    assert fsm.feed_bytes(f1) == []

    # Tampered header length or payload bit rejected
    f2 = bytearray(encode_frame(2, b"cmd:open", KEY, session_id=100))
    f2[12] ^= 0x01
    assert fsm.feed_bytes(bytes(f2)) == []

    # Reboot establishes new random session ID; captured frame from old session 100 is rejected
    fsm.start_new_session(200)
    old_f3 = encode_frame(3, b"cmd:open", KEY, session_id=100)
    assert fsm.feed_bytes(old_f3) == []
    new_f1 = encode_frame(1, b"cmd:open", KEY, session_id=200)
    assert fsm.feed_bytes(new_f1) == [(1, b"cmd:open")]


def test_mutation_fuzzer_accepts_zero_bad_frames():
    assert run_mutation_fuzz(iterations=1000) == 0

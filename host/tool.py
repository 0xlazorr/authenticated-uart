"""Host UART frame sender and mutation fuzzer."""

import os
import random
from protocol import ParserFSM, encode_frame


def run_mutation_fuzz(iterations: int = 2000, seed: int = 1337) -> int:
    """Feed random garbage and bit-flipped frames into ParserFSM; assert zero false accepts."""
    rng = random.Random(seed)
    key = os.urandom(32)
    fsm = ParserFSM(key, session_id=0xCAFEBABE)
    accepted_bad = 0

    for seq in range(1, iterations + 1):
        noise = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))
        if fsm.feed_bytes(noise):
            accepted_bad += 1

        valid = bytearray(encode_frame(seq, b"sensor_cmd", key, session_id=0xCAFEBABE))
        # Flip one random bit inside header/payload/tag (excluding index 0 start byte)
        idx = rng.randint(1, len(valid) - 1)
        valid[idx] ^= 1 << rng.randint(0, 7)
        if fsm.feed_bytes(bytes(valid)):
            accepted_bad += 1

    fsm.close()
    return accepted_bad

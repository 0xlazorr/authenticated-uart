# authenticated-uart

Authenticated serial framing protocol with byte-wise resync FSM and replay defense.

## Architecture

Frames UART streams with start byte, 32-bit boot session ID, payload length, monotonic sequence number, and 128-bit truncated HMAC-SHA256 tag; includes both C ISR ring-buffer/FSM code and Python host parser/mutation-fuzzer tools.

## Usage & Verification

```bash
pytest -q tests/test_uart.py
```

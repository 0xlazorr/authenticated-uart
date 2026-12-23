#include "parser.h"
#include <string.h>

static uint32_t read_be32(const uint8_t *b) {
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static uint16_t read_be16(const uint8_t *b) {
    return (uint16_t)(((uint16_t)b[0] << 8) | (uint16_t)b[1]);
}

static int ct_tag_eq(const uint8_t a[UART_TAG_LEN], const uint8_t b[UART_TAG_LEN]) {
    uint32_t diff = 0;
    for (size_t i = 0; i < UART_TAG_LEN; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    return (int)(1u & ((diff - 1u) >> 8));
}

void uart_ring_init(uart_ringbuf_t *rb) {
    rb->head = 0;
    rb->tail = 0;
}

int uart_ring_push_isr(uart_ringbuf_t *rb, uint8_t byte_val) {
    uint16_t next = (uint16_t)((rb->head + 1u) & (UART_RING_SIZE - 1u));
    if (next == rb->tail) {
        return -1; /* Buffer full */
    }
    rb->buf[rb->head] = byte_val;
    rb->head = next;
    return 0;
}

int uart_ring_pop(uart_ringbuf_t *rb, uint8_t *out) {
    if (rb->tail == rb->head) {
        return -1;
    }
    *out = rb->buf[rb->tail];
    rb->tail = (uint16_t)((rb->tail + 1u) & (UART_RING_SIZE - 1u));
    return 0;
}

void uart_parser_init(uart_parser_t *p, const uint8_t key[32], uint32_t session_id, uint32_t timeout_ms, uart_hmac_fn fn) {
    memcpy(p->key, key, 32);
    p->session_id = session_id;
    p->last_seq = -1;
    p->timeout_ms = timeout_ms;
    p->last_rx_ms = 0;
    p->state = UART_STATE_WAIT_START;
    p->payload_len = 0;
    p->idx = 0;
    p->hmac_fn = fn;
}

void uart_parser_wipe(uart_parser_t *p) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < sizeof(*p); i++) {
        vp[i] = 0;
    }
}

int uart_parser_feed(uart_parser_t *p, uint8_t b, uint32_t now_ms, uint32_t *seq_out, const uint8_t **payload_out, uint16_t *len_out) {
    if (p->state != UART_STATE_WAIT_START && (now_ms - p->last_rx_ms) > p->timeout_ms) {
        p->state = UART_STATE_WAIT_START;
        p->idx = 0;
    }
    p->last_rx_ms = now_ms;

    switch (p->state) {
    case UART_STATE_WAIT_START:
        if (b == UART_START_BYTE) {
            p->idx = 0;
            p->state = UART_STATE_READ_HEADER;
        }
        return 0;

    case UART_STATE_READ_HEADER:
        p->scratch[p->idx++] = b;
        if (p->idx == UART_HEADER_LEN) {
            uint16_t plen = read_be16(p->scratch + 4);
            if (plen > UART_MAX_PAYLOAD) {
                p->state = UART_STATE_WAIT_START;
                p->idx = 0;
                return 0;
            }
            p->payload_len = plen;
            p->state = (plen == 0) ? UART_STATE_READ_TAG : UART_STATE_READ_PAYLOAD;
        }
        return 0;

    case UART_STATE_READ_PAYLOAD:
        p->scratch[p->idx++] = b;
        if (p->idx == (uint16_t)(UART_HEADER_LEN + p->payload_len)) {
            p->state = UART_STATE_READ_TAG;
        }
        return 0;

    case UART_STATE_READ_TAG:
        p->scratch[p->idx++] = b;
        if (p->idx == (uint16_t)(UART_HEADER_LEN + p->payload_len + UART_TAG_LEN)) {
            if (!p->hmac_fn) {
                p->state = UART_STATE_WAIT_START;
                p->idx = 0;
                return 0;
            }
            uint16_t body_len = (uint16_t)(UART_HEADER_LEN + p->payload_len);
            uint8_t expected[UART_TAG_LEN];
            p->hmac_fn(p->key, 32, p->scratch, body_len, expected);
            p->state = UART_STATE_WAIT_START;
            p->idx = 0;

            int tag_ok = ct_tag_eq(p->scratch + body_len, expected);
            volatile uint8_t *wipe_tag = expected;
            for (size_t i = 0; i < sizeof(expected); i++) {
                wipe_tag[i] = 0;
            }
            if (!tag_ok) {
                return 0;
            }
            uint32_t sess = read_be32(p->scratch);
            uint32_t seq = read_be32(p->scratch + 6);
            if (sess != p->session_id || (int64_t)seq <= p->last_seq) {
                return 0;
            }
            p->last_seq = (int64_t)seq;
            *seq_out = seq;
            *payload_out = p->scratch + UART_HEADER_LEN;
            *len_out = p->payload_len;
            return 1;
        }
        return 0;
    }
    p->state = UART_STATE_WAIT_START;
    return 0;
}

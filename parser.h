/* Embedded C byte-wise authenticated UART ring buffer and frame parser FSM */
#ifndef UART_PARSER_H
#define UART_PARSER_H

#include <stddef.h>
#include <stdint.h>

#define UART_START_BYTE 0xAAu
#define UART_MAX_PAYLOAD 256u
#define UART_HEADER_LEN 10u
#define UART_TAG_LEN 16u
#define UART_RING_SIZE 512u /* Power of two for lock-free SPSC ISR ring buffer */

typedef enum {
    UART_STATE_WAIT_START = 0,
    UART_STATE_READ_HEADER,
    UART_STATE_READ_PAYLOAD,
    UART_STATE_READ_TAG
} uart_state_t;

typedef struct {
    volatile uint16_t head;
    volatile uint16_t tail;
    uint8_t buf[UART_RING_SIZE];
} uart_ringbuf_t;

typedef void (*uart_hmac_fn)(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t tag_out[16]);

typedef struct {
    uint8_t key[32];
    uint32_t session_id;
    int64_t last_seq;
    uint32_t timeout_ms;
    uint32_t last_rx_ms;
    uart_state_t state;
    uint16_t payload_len;
    uint16_t idx;
    uint8_t scratch[UART_HEADER_LEN + UART_MAX_PAYLOAD + UART_TAG_LEN];
    uart_hmac_fn hmac_fn;
} uart_parser_t;

void uart_ring_init(uart_ringbuf_t *rb);
int uart_ring_push_isr(uart_ringbuf_t *rb, uint8_t byte_val);
int uart_ring_pop(uart_ringbuf_t *rb, uint8_t *out);

void uart_parser_init(uart_parser_t *p, const uint8_t key[32], uint32_t session_id, uint32_t timeout_ms, uart_hmac_fn fn);
void uart_parser_wipe(uart_parser_t *p);
int uart_parser_feed(uart_parser_t *p, uint8_t b, uint32_t now_ms, uint32_t *seq_out, const uint8_t **payload_out, uint16_t *len_out);

#endif

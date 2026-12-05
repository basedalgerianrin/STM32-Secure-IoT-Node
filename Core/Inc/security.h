/*
 * security.h
 *
 * Signed telemetry with replay protection.
 *
 * Message format (plain text, fits an Adafruit IO text feed):
 *   t=<temp in tenths C>;c=<counter>;s=<session id hex>;h=<HMAC-SHA256 hex>
 *   e.g. t=231;c=42;s=9F3A11C0;h=4b1e...(64 hex chars)
 *
 * - h : HMAC-SHA256 over everything before ";h=", using a shared secret key
 *       -> detects forged or modified messages (integrity + authenticity)
 * - c : counter that must strictly increase
 *       -> detects replays of old messages within this boot
 * - s : random session id from the hardware RNG, new every boot
 *       -> detects replays of messages captured before a reboot
 */

#ifndef SECURITY_H
#define SECURITY_H

#include <stdint.h>
#include <stddef.h>

#define SEC_MAX_MSG_LEN 128

typedef enum {
	SEC_OK = 0,
	SEC_BAD_FORMAT,     /* malformed or oversized message */
	SEC_BAD_MAC,        /* signature wrong -> forged or modified */
	SEC_WRONG_SESSION,  /* valid signature but from an earlier boot -> replay */
	SEC_REPLAY          /* valid signature but old counter -> replay */
} sec_result_t;

/* Call once at start-up with a random value from the hardware RNG */
void sec_init(uint32_t session_id);

/* Builds a signed message into out. Returns its length, or -1 on error */
int sec_sign(int32_t temp_tenths, char *out, size_t outlen);

/* Checks a received message. On SEC_OK, *temp_tenths holds the value */
sec_result_t sec_verify(const char *msg, size_t len, int32_t *temp_tenths);

/* Human-readable result for PuTTY and the dashboard */
const char *sec_result_str(sec_result_t r);

#endif /* SECURITY_H */

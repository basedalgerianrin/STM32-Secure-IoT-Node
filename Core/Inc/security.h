/*
 * security.h
 *
 *  Signed messages with replay protection
 *
 *  Message format: t=<temp x10>;c=<counter>;s=<session id>;h=<signature>
 *  e.g. t=231;c=42;s=9F3A11C0;h=4b1e... (64 hex characters)
 *
 *  h = HMAC-SHA256 signature, stops fake or changed messages
 *  c = counter, goes up every message, stops replays
 *  s = random session id, new every boot, stops replays from before a reboot
 */

#ifndef SECURITY_H
#define SECURITY_H

#include <stdint.h>
#include <stddef.h>

#define SEC_MAX_MSG_LEN 128

typedef enum {
	SEC_OK = 0,
	SEC_BAD_FORMAT,     // wrong format or too long
	SEC_BAD_MAC,        // wrong signature: fake or changed
	SEC_WRONG_SESSION,  // old session: replay
	SEC_REPLAY          // old counter: replay
} sec_result_t;

// Call once at start-up with a random number
void sec_init(uint32_t session_id);

// Build a signed message, returns length or -1
int sec_sign(int32_t temp_tenths, char *out, size_t outlen);

// Check a received message, SEC_OK = temp is valid
sec_result_t sec_verify(const char *msg, size_t len, int32_t *temp_tenths);

// Result as text for PuTTY and the dashboard
const char *sec_result_str(sec_result_t r);

#endif /* SECURITY_H */

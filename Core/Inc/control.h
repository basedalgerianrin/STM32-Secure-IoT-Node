/*
 * control.h - validation of commands arriving from the cloud dashboard.
 * Pure C (no HAL) so it can be unit-tested on a laptop.
 * Rule: anything not explicitly allowed is rejected (allowlist).
 */
#ifndef CONTROL_H
#define CONTROL_H

#include <stdint.h>
#include <stddef.h>

#define CTL_MAX_LEN      16   /* longest message we will even look at */
#define CTL_RATE_MAX     5    /* commands allowed ...                 */
#define CTL_RATE_WINDOW  10   /* ... per this many seconds            */

typedef enum { CMD_ARM, CMD_DISARM, CMD_LOCKDOWN } ctl_cmd_t;

typedef enum {
	CTL_OK,
	CTL_TOO_LONG,
	CTL_UNKNOWN,
	CTL_BAD_VALUE,
	CTL_RATE,
	CTL_LOCKED
} ctl_result_t;

typedef struct {
	uint32_t windowStart;  /* second the current window began */
	uint8_t  count;        /* commands accepted in this window */
	uint8_t  started;      /* 0 until the first command */
} ctl_rate_t;

/* len is the length the SENDER claimed; it is checked before msg is read */
ctl_result_t ctl_parse_command(const char *msg, size_t len, ctl_cmd_t *cmd);
ctl_result_t ctl_parse_brightness(const char *msg, size_t len, uint8_t *percent);

/* returns 1 if allowed, 0 if the limit is exceeded */
int ctl_rate_allow(ctl_rate_t *r, uint32_t nowSeconds);

/* copy untrusted text for logging: max CTL_MAX_LEN chars, non-printables -> '?' */
void ctl_sanitize(const char *in, size_t len, char *out, size_t outSize);

const char *ctl_result_str(ctl_result_t r);

#endif

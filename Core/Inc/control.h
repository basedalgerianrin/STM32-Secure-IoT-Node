/*
 * control.h
 *
 *  Checks commands from the dashboard before the board uses them
 *  No HAL code, so it can be tested on the laptop
 */
#ifndef CONTROL_H
#define CONTROL_H

#include <stdint.h>
#include <stddef.h>

#define CTL_MAX_LEN      16   // longest message allowed
#define CTL_RATE_MAX     5    // max commands
#define CTL_RATE_WINDOW  10   // per 10 seconds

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
	uint32_t windowStart;  // when the current window started
	uint8_t  count;        // commands in this window
	uint8_t  started;      // 0 until the first command
} ctl_rate_t;

// len = length the sender claimed, checked first
ctl_result_t ctl_parse_command(const char *msg, size_t len, ctl_cmd_t *cmd);
ctl_result_t ctl_parse_brightness(const char *msg, size_t len, uint8_t *percent);

// 1 = allowed, 0 = over the limit
int ctl_rate_allow(ctl_rate_t *r, uint32_t nowSeconds);

// Make a safe copy of the message for the log
void ctl_sanitize(const char *in, size_t len, char *out, size_t outSize);

const char *ctl_result_str(ctl_result_t r);

#endif

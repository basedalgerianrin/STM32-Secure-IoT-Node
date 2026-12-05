/*
 * control.c - see control.h
 */
#include "control.h"
#include <string.h>

/* exact match: same length AND same bytes (so "ARMX" or "arm" never match "ARM") */
static int matches(const char *msg, size_t len, const char *word)
{
	return len == strlen(word) && memcmp(msg, word, len) == 0;
}

ctl_result_t ctl_parse_command(const char *msg, size_t len, ctl_cmd_t *cmd)
{
	if (len > CTL_MAX_LEN) return CTL_TOO_LONG;   /* checked first: never read past this */

	if (matches(msg, len, "ARM"))      { *cmd = CMD_ARM;      return CTL_OK; }
	if (matches(msg, len, "DISARM"))   { *cmd = CMD_DISARM;   return CTL_OK; }
	if (matches(msg, len, "LOCKDOWN")) { *cmd = CMD_LOCKDOWN; return CTL_OK; }
	return CTL_UNKNOWN;
}

ctl_result_t ctl_parse_brightness(const char *msg, size_t len, uint8_t *percent)
{
	unsigned value = 0;

	if (len < 1 || len > 3) return CTL_BAD_VALUE;  /* "0" .. "100" */
	for (size_t i = 0; i < len; i++) {
		if (msg[i] < '0' || msg[i] > '9') return CTL_BAD_VALUE;  /* digits only: no '-', '.', spaces */
		value = value * 10 + (unsigned)(msg[i] - '0');
	}
	if (value > 100) return CTL_BAD_VALUE;
	*percent = (uint8_t)value;
	return CTL_OK;
}

int ctl_rate_allow(ctl_rate_t *r, uint32_t nowSeconds)
{
	/* fixed window: start a new window when the old one is CTL_RATE_WINDOW seconds old */
	if (!r->started || (uint32_t)(nowSeconds - r->windowStart) >= CTL_RATE_WINDOW) {
		r->started = 1;
		r->windowStart = nowSeconds;
		r->count = 0;
	}
	if (r->count >= CTL_RATE_MAX) return 0;
	r->count++;
	return 1;
}

void ctl_sanitize(const char *in, size_t len, char *out, size_t outSize)
{
	size_t n = len;
	if (n > CTL_MAX_LEN) n = CTL_MAX_LEN;
	if (n > outSize - 1) n = outSize - 1;
	for (size_t i = 0; i < n; i++) {
		out[i] = (in[i] >= 32 && in[i] <= 126) ? in[i] : '?';  /* printable ASCII only */
	}
	out[n] = '\0';
}

const char *ctl_result_str(ctl_result_t r)
{
	switch (r) {
	case CTL_OK:        return "ok";
	case CTL_TOO_LONG:  return "too long";
	case CTL_UNKNOWN:   return "unknown";
	case CTL_BAD_VALUE: return "bad value";
	case CTL_RATE:      return "rate limit";
	case CTL_LOCKED:    return "locked";
	default:            return "?";
	}
}

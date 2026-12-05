/* Host unit tests: run on the laptop with gcc, NOT part of the firmware build.
 * gcc -Wall -Wextra -I Core/Inc tests/test_host.c Core/Src/control.c -o tests/run_tests && ./tests/run_tests
 */
#include <stdio.h>
#include <string.h>
#include "control.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

static void test_commands(void)
{
	ctl_cmd_t cmd;
	CHECK(ctl_parse_command("ARM", 3, &cmd) == CTL_OK && cmd == CMD_ARM);
	CHECK(ctl_parse_command("DISARM", 6, &cmd) == CTL_OK && cmd == CMD_DISARM);
	CHECK(ctl_parse_command("LOCKDOWN", 8, &cmd) == CTL_OK && cmd == CMD_LOCKDOWN);
	CHECK(ctl_parse_command("arm", 3, &cmd) == CTL_UNKNOWN);        /* case-sensitive */
	CHECK(ctl_parse_command("ARMX", 4, &cmd) == CTL_UNKNOWN);       /* no prefix match */
	CHECK(ctl_parse_command("AR", 2, &cmd) == CTL_UNKNOWN);
	CHECK(ctl_parse_command("", 0, &cmd) == CTL_UNKNOWN);
	CHECK(ctl_parse_command("rm -rf /", 8, &cmd) == CTL_UNKNOWN);
	CHECK(ctl_parse_command("AAAAAAAAAAAAAAAAA", 17, &cmd) == CTL_TOO_LONG);
	CHECK(ctl_parse_command("ARM", 5000, &cmd) == CTL_TOO_LONG);    /* length checked before reading */
}

static void test_brightness(void)
{
	uint8_t p;
	CHECK(ctl_parse_brightness("0", 1, &p) == CTL_OK && p == 0);
	CHECK(ctl_parse_brightness("55", 2, &p) == CTL_OK && p == 55);
	CHECK(ctl_parse_brightness("100", 3, &p) == CTL_OK && p == 100);
	CHECK(ctl_parse_brightness("101", 3, &p) == CTL_BAD_VALUE);
	CHECK(ctl_parse_brightness("150", 3, &p) == CTL_BAD_VALUE);
	CHECK(ctl_parse_brightness("-5", 2, &p) == CTL_BAD_VALUE);
	CHECK(ctl_parse_brightness("5a", 2, &p) == CTL_BAD_VALUE);
	CHECK(ctl_parse_brightness("", 0, &p) == CTL_BAD_VALUE);
	CHECK(ctl_parse_brightness("0100", 4, &p) == CTL_BAD_VALUE);   /* max 3 characters */
	CHECK(ctl_parse_brightness("50.5", 4, &p) == CTL_BAD_VALUE);
}

static void test_rate(void)
{
	ctl_rate_t r;
	memset(&r, 0, sizeof(r));
	for (int i = 0; i < 5; i++) CHECK(ctl_rate_allow(&r, 100) == 1);  /* 5 allowed */
	CHECK(ctl_rate_allow(&r, 105) == 0);                               /* 6th in window refused */
	CHECK(ctl_rate_allow(&r, 109) == 0);
	CHECK(ctl_rate_allow(&r, 110) == 1);                               /* new window */
}

static void test_sanitize(void)
{
	char out[CTL_MAX_LEN + 1];
	ctl_sanitize("FOO", 3, out, sizeof(out));
	CHECK(strcmp(out, "FOO") == 0);
	ctl_sanitize("A\r\nB", 4, out, sizeof(out));
	CHECK(strcmp(out, "A??B") == 0);                                   /* no fake log lines */
	ctl_sanitize("0123456789ABCDEFGHIJ", 20, out, sizeof(out));
	CHECK(strcmp(out, "0123456789ABCDEF") == 0);                       /* truncated to 16 */
}

int main(void)
{
	test_commands();
	test_brightness();
	test_rate();
	test_sanitize();
	if (failures == 0) printf("ALL TESTS PASSED\n");
	return failures ? 1 : 0;
}

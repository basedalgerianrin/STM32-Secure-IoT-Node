# Secure IoT Sensor Node: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add dashboard control (commands and a brightness slider), physical tamper detection and an attack demo to the existing signed-telemetry STM32 project, ready for the Monday 2026-12-07 demo.

**Architecture:**
- Input validation and tamper logic go in two small HAL-free C modules, `control.c` and `tamper.c`. These are unit-tested on the laptop with gcc before they touch the board.
- `userApp.c` connects them to MQTT, TIM2 PWM and TIM6. It keeps the existing pattern: callbacks set flags, and the main loop does the work.

**Tech stack:** STM32L475VG, HAL and BSP (FW_L4 V1.18.2), Paho MQTT embedded client, Adafruit IO, gcc for host tests, Python with paho-mqtt for the attack script.

**Spec:** `docs/specs/2026-12-05-secure-iot-node-design.md`

## Global Constraints

- CubeMX 6.17.0, CubeIDE 2.1.1 and FW_L4 V1.18.2 **only**. Never accept an update or migration prompt.
- Never commit, print or upload `Core/Inc/SecretKey.h`, `Core/Inc/CloudBrokerCredentials.h` or `Core/Inc/Wifi_Credentials.h`.
- Adafruit IO free tier: 10 feeds and 30 publishes a minute. Events are throttled to 1 every 4 s.
- MQTT callbacks only copy data and set flags. Publishing happens only from the main loop.
- Every line must be explainable by the student in the Q&A. Keep the code plain.

**Paths:** all paths are relative to the project root:
`C:\Users\aweso\OneDrive - Atlantic TU\Year 3\Embedded systems\STM32 Workspace\Project_IoT_2026_V2_copy`
In WSL, that is `/mnt/c/Users/aweso/OneDrive - Atlantic TU/Year 3/Embedded systems/STM32 Workspace/Project_IoT_2026_V2_copy`.

## File Map

| File | Status | Responsibility |
|---|---|---|
| `Project_IoT_2026_V01.ioc` (CubeMX) | modify | Add TIM2_CH1 PWM on PA5 and the TIM6 100 ms interrupt |
| `Core/Inc/control.h`, `Core/Src/control.c` | create | Parse commands and brightness, sanitise for logging, rate limiter. Pure C. |
| `Core/Inc/tamper.h`, `Core/Src/tamper.c` | create | Tamper detector using a reference reading and 2 consecutive readings. Pure C. |
| `tests/test_host.c` | create | Host unit tests for both modules. Not part of the firmware build, which only compiles Core, Drivers, Middleware, WiFi and Common. |
| `Core/Src/userApp.c` | modify | New feeds, subscriptions, event throttle, BOOT event, PWM, tamper wiring |
| `tools/attack_demo.py` | create | Laptop attack script: replay, forgery, injection |
| `docs/architecture.md`, `docs/architecture.png` | create | Diagram for submission |

---

### Task 1: CubeMX — TIM2 PWM on LED1 and the TIM6 100 ms interrupt (you do this in CubeMX)

**Files:**
- Modify: `Project_IoT_2026_V01.ioc`
- CubeMX regenerates: `Core/Src/main.c`, `Core/Inc/main.h`, `Core/Src/stm32l4xx_hal_msp.c`, `Core/Src/stm32l4xx_it.c`, `Core/Inc/stm32l4xx_hal_conf.h`

**Interfaces:**
- Produces: global handles `TIM_HandleTypeDef htim2` (PWM, channel 1 on PA5) and `TIM_HandleTypeDef htim6` (update interrupt every 100 ms), both defined in `main.c`.

The timer clock is 80 MHz (`RCC.APB1TimFreq_Value=80000000` in the .ioc).
- TIM2: 80 MHz / (79+1) = 1 MHz, then / (999+1) = **1 kHz PWM**. The duty cycle is `CCR1 / 1000`.
- TIM6: 80 MHz / (7999+1) = 10 kHz, then / (999+1) = **10 Hz**, which is every 100 ms.

- [ ] **Step 1: Back up and open the project.** Close CubeIDE. Open `Project_IoT_2026_V01.ioc` in CubeMX 6.17.0. If it asks to migrate or update, click **No / Continue with current version**.

- [ ] **Step 2: Set PA5 to TIM2_CH1.** In the Pinout view, left-click pin **PA5** and choose **TIM2_CH1**. It will lose its `ARD_D13` label, which is expected because nothing in our code uses it. If TIM2_CH1 is not offered, stop and report back.

- [ ] **Step 3: Configure TIM2.** Go to Timers → TIM2:
  - Channel1 = **PWM Generation CH1**
  - Prescaler = **79**
  - Counter Period = **999**
  - Pulse = **0**
  - Mode = PWM mode 1
  - Polarity = High

- [ ] **Step 4: Configure TIM6.** Go to Timers → TIM6:
  - Tick **Activated**
  - Prescaler = **7999**
  - Counter Period = **999**
  - On the NVIC Settings tab, tick **TIM6 global interrupt, DAC1 and DAC2 underrun error interrupts**.

- [ ] **Step 5: Generate the code.** Click **GENERATE CODE**. Check that the Project Manager toolchain is still **STM32CubeIDE**.

- [ ] **Step 6: Check that the generated code kept our code.** In WSL, run:

```bash
cd "/mnt/c/Users/aweso/OneDrive - Atlantic TU/Year 3/Embedded systems/STM32 Workspace/Project_IoT_2026_V2_copy"
grep -n "userApp();\|MX_TIM2_Init();\|MX_TIM6_Init();\|HAL_TIM_PeriodElapsedCallback" Core/Src/main.c
grep -n "define HAL_TIM_MODULE_ENABLED" Core/Inc/stm32l4xx_hal_conf.h
git status --short
```

You should see:
- `userApp();` still inside `USER CODE BEGIN 2`.
- `MX_TIM2_Init();` and `MX_TIM6_Init();` present.
- **No** `HAL_TIM_PeriodElapsedCallback` in main.c.
- `HAL_TIM_MODULE_ENABLED` defined and not commented out.
- `git status` showing changes only to generated files and the .ioc, with no change to `userApp.c` or `security.c`.

- [ ] **Step 7: Build and flash.** Open CubeIDE with the OneDrive workspace. Run Project → Build. You should get **0 errors**. Flash the board and open PuTTY at 115200 baud. Signed publishes should continue every 10 s, exactly as before, which shows nothing broke.

- [ ] **Step 8: Commit**

```bash
git add -A && git status --short | grep -iE 'secret|credential'; git commit -m "CubeMX: TIM2_CH1 PWM on PA5 (LED1), TIM6 100ms interrupt"
```

The `grep` must print nothing before you commit.

---

### Task 2: `control` module — command and brightness validation, sanitiser, rate limiter (tested on the host)

**Files:**
- Create: `Core/Inc/control.h`, `Core/Src/control.c`, `tests/test_host.c`
- Modify: `.gitignore`, to add `tests/run_tests`

**Interfaces:**
- Produces (used in Task 4):

```c
#define CTL_MAX_LEN 16
typedef enum { CMD_ARM, CMD_DISARM, CMD_LOCKDOWN } ctl_cmd_t;
typedef enum { CTL_OK, CTL_TOO_LONG, CTL_UNKNOWN, CTL_BAD_VALUE, CTL_RATE, CTL_LOCKED } ctl_result_t;
typedef struct { uint32_t windowStart; uint8_t count; uint8_t started; } ctl_rate_t;
ctl_result_t ctl_parse_command(const char *msg, size_t len, ctl_cmd_t *cmd);
ctl_result_t ctl_parse_brightness(const char *msg, size_t len, uint8_t *percent);
int  ctl_rate_allow(ctl_rate_t *r, uint32_t nowSeconds);
void ctl_sanitize(const char *in, size_t len, char *out, size_t outSize);
const char *ctl_result_str(ctl_result_t r);
```

- [ ] **Step 1: Write the failing tests.** Create `tests/test_host.c`:

```c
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
```

- [ ] **Step 2: Run the tests and check that they fail.**

```bash
gcc -Wall -Wextra -I Core/Inc tests/test_host.c Core/Src/control.c -o tests/run_tests && ./tests/run_tests
```

Expected: a compile error, `control.h: No such file or directory`.

- [ ] **Step 3: Write `Core/Inc/control.h`.**

```c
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
```

- [ ] **Step 4: Write `Core/Src/control.c`.**

```c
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
```

- [ ] **Step 5: Run the tests and check that they pass.**

```bash
gcc -Wall -Wextra -I Core/Inc tests/test_host.c Core/Src/control.c -o tests/run_tests && ./tests/run_tests
```

Expected: `ALL TESTS PASSED`, with no compiler warnings.

- [ ] **Step 6: Build the firmware in CubeIDE.** Run Project → Build and expect **0 errors**. CubeIDE picks up `control.c` automatically because it is in `Core/Src`.

- [ ] **Step 7: Commit.** First add `tests/run_tests` to `.gitignore` (under `# Build output`), then:

```bash
git add .gitignore Core/Inc/control.h Core/Src/control.c tests/test_host.c
git commit -m "control: allowlist command parser, brightness validator, rate limiter, log sanitiser + host tests"
```

---

### Task 3: `tamper` module — reference reading and 2-in-a-row detector (tested on the host)

**Files:**
- Create: `Core/Inc/tamper.h`, `Core/Src/tamper.c`
- Modify: `tests/test_host.c`

**Interfaces:**
- Produces (used in Task 5):

```c
#define TAMPER_THRESHOLD_MG 300
#define TAMPER_CONSECUTIVE  2
typedef struct { int16_t ref[3]; uint8_t over; uint8_t armed; uint8_t tripped; } tamper_t;
void tamper_arm(tamper_t *t, const int16_t xyz[3]);
void tamper_disarm(tamper_t *t);
int  tamper_update(tamper_t *t, const int16_t xyz[3]);   /* 1 only on the reading that trips */
```

- [ ] **Step 1: Add the failing tests.** In `tests/test_host.c`, add `#include "tamper.h"` below `#include "control.h"`. Add this function above `main`:

```c
static void test_tamper(void)
{
	tamper_t t;
	const int16_t flat[3]   = {0, 0, 1000};      /* lying on the desk */
	const int16_t bump[3]   = {500, 0, 1000};    /* big jolt */
	const int16_t small[3]  = {200, 0, 1000};    /* under threshold */
	const int16_t tilted[3] = {0, 700, 700};     /* picked up and tilted */

	memset(&t, 0, sizeof(t));
	CHECK(tamper_update(&t, bump) == 0);         /* not armed: ignored */

	tamper_arm(&t, flat);
	CHECK(tamper_update(&t, small) == 0);        /* below 300 mg */
	CHECK(tamper_update(&t, bump) == 0);         /* 1 reading over: not yet */
	CHECK(tamper_update(&t, flat) == 0);         /* back to normal resets the count */
	CHECK(tamper_update(&t, bump) == 0);
	CHECK(tamper_update(&t, flat) == 0);         /* single bumps never trip */

	CHECK(tamper_update(&t, tilted) == 0);
	CHECK(tamper_update(&t, tilted) == 1);       /* 2 in a row: TAMPER */
	CHECK(t.tripped == 1);
	CHECK(tamper_update(&t, tilted) == 0);       /* reported once only */
	CHECK(tamper_update(&t, flat) == 0);
	CHECK(t.tripped == 1);                       /* latched: putting it back does not clear */

	tamper_disarm(&t);
	CHECK(t.tripped == 0 && t.armed == 0);
	CHECK(tamper_update(&t, tilted) == 0);       /* disarmed: ignored */
}
```

Then add `test_tamper();` in `main` after `test_sanitize();`.

- [ ] **Step 2: Run the tests and check that they fail.**

```bash
gcc -Wall -Wextra -I Core/Inc tests/test_host.c Core/Src/control.c Core/Src/tamper.c -o tests/run_tests && ./tests/run_tests
```

Expected: a compile error, `tamper.h: No such file or directory`.

- [ ] **Step 3: Write `Core/Inc/tamper.h`.**

```c
/*
 * tamper.h - physical tamper detection from accelerometer readings (mg).
 * Pure C (no HAL) so it can be unit-tested on a laptop.
 */
#ifndef TAMPER_H
#define TAMPER_H

#include <stdint.h>

#define TAMPER_THRESHOLD_MG 300   /* how far any axis may move from the reference */
#define TAMPER_CONSECUTIVE  2     /* readings in a row needed (filters desk bumps) */

typedef struct {
	int16_t ref[3];    /* x, y, z captured when ARMED */
	uint8_t over;      /* consecutive readings over threshold */
	uint8_t armed;
	uint8_t tripped;   /* latched until disarm */
} tamper_t;

void tamper_arm(tamper_t *t, const int16_t xyz[3]);
void tamper_disarm(tamper_t *t);

/* feed one reading; returns 1 only on the reading that trips the alarm */
int tamper_update(tamper_t *t, const int16_t xyz[3]);

#endif
```

- [ ] **Step 4: Write `Core/Src/tamper.c`.**

```c
/*
 * tamper.c - see tamper.h
 */
#include "tamper.h"

void tamper_arm(tamper_t *t, const int16_t xyz[3])
{
	for (int i = 0; i < 3; i++) t->ref[i] = xyz[i];
	t->over = 0;
	t->tripped = 0;
	t->armed = 1;
}

void tamper_disarm(tamper_t *t)
{
	t->armed = 0;
	t->tripped = 0;
	t->over = 0;
}

int tamper_update(tamper_t *t, const int16_t xyz[3])
{
	int moved = 0;

	if (!t->armed || t->tripped) return 0;

	for (int i = 0; i < 3; i++) {
		int32_t diff = (int32_t)xyz[i] - t->ref[i];   /* 32-bit: int16 subtraction could overflow */
		if (diff < 0) diff = -diff;
		if (diff > TAMPER_THRESHOLD_MG) moved = 1;
	}

	if (moved) t->over++;
	else       t->over = 0;          /* must be IN A ROW */

	if (t->over >= TAMPER_CONSECUTIVE) {
		t->tripped = 1;
		return 1;
	}
	return 0;
}
```

- [ ] **Step 5: Run the tests and check that they pass.** Use the same command as Step 2. Expected: `ALL TESTS PASSED`.

- [ ] **Step 6: Build in CubeIDE.** Expect 0 errors.

- [ ] **Step 7: Commit**

```bash
git add Core/Inc/tamper.h Core/Src/tamper.c tests/test_host.c
git commit -m "tamper: reference + 2-consecutive-reading detector, latched, with host tests"
```

---

### Task 4: Wire dashboard control into `userApp.c` (device-control, led-brightness, event throttle, BOOT)

**Files:**
- Modify: `Core/Src/userApp.c`

**Interfaces:**
- Consumes: Task 2 `control.h` API; `htim2` from Task 1.
- Produces (used in Task 5): `static void publishEvent(MQTTClient *client, const char *text)`, `static void applyCommand(MQTTClient *client, ctl_cmd_t cmd)`, `static char topicTamper[]`, `static volatile uint32_t uptimeSeconds`.

**Before you start:** in Adafruit IO, create the feeds **`device-control`**, **`led-brightness`** and **`tamper-state`**. The keys must match exactly.

- [ ] **Step 1: Includes and globals.** Below `#include "security.h"`, add:

```c
#include "control.h"
```

Below `#define PUBLISH_INTERVAL_S 10`, add:

```c
#define EVENT_MIN_GAP_S    4	//security-events throttle: max 15/min, keeps us under 30/min total
```

Below `extern RNG_HandleTypeDef hrng;`, add:

```c
extern TIM_HandleTypeDef htim2;	//PWM for LED1 brightness (PA5, TIM2_CH1)
```

Replace the three topic declarations with:

```c
//Feed topics, built at start-up from your Adafruit IO username
static char topicTelemetry[MQTT_TOPIC_BUFFER_SIZE];	//signed messages (text feed)
static char topicVerified[MQTT_TOPIC_BUFFER_SIZE];	//only authentic values (number feed -> gauge)
static char topicEvents[MQTT_TOPIC_BUFFER_SIZE];	//security log (text feed -> stream block)
static char topicTamper[MQTT_TOPIC_BUFFER_SIZE];	//1 = tamper alarm, 0 = clear
static char topicControl[MQTT_TOPIC_BUFFER_SIZE];	//dashboard buttons: ARM / DISARM / LOCKDOWN
static char topicBrightness[MQTT_TOPIC_BUFFER_SIZE];	//dashboard slider: 0-100

//Seconds since the RTC started (used by the rate limiter and event throttle)
static volatile uint32_t uptimeSeconds = 0;

//Dashboard messages, copied by the MQTT callback, handled in the main loop
static volatile uint8_t controlPending = 0, brightnessPending = 0;
static char controlMsg[CTL_MAX_LEN + 1], brightnessMsg[CTL_MAX_LEN + 1];
static size_t controlLen, brightnessLen;	//length the SENDER claimed (may be > CTL_MAX_LEN)

static ctl_rate_t rateLimiter;	//shared by both control feeds
static uint8_t lockdown = 0;
static uint32_t lastEventTime = 0;
static uint8_t eventSent = 0;
```

- [ ] **Step 2: Count seconds in the RTC callback.** Replace the body of `HAL_RTCEx_WakeUpTimerEventCallback` with:

```c
	timeDisplay = 1;
	uptimeSeconds++;
	if (++secondsCount >= PUBLISH_INTERVAL_S) {
		secondsCount = 0;
		publishTemperature = 1;
	}
```

- [ ] **Step 3: Route the new topics in `subscribeMessageHandler`.** Replace the final `if (strcmp(mqtt_topic, topicTelemetry) == 0) { ... }` block with:

```c
	if (strcmp(mqtt_topic, topicTelemetry) == 0) {
		//Verify here, but publish the result from the main loop:
		//publishing from inside an MQTT callback can corrupt the client's buffers
		lastResult = sec_verify(mqtt_msg, msgLen, &lastVerifiedTemp);
		verifyPending = 1;
	}
	else if (strcmp(mqtt_topic, topicControl) == 0) {
		//Copy at most CTL_MAX_LEN bytes, but remember the real length so
		//ctl_parse_command can reject oversized messages
		size_t n = (msgLen > CTL_MAX_LEN) ? CTL_MAX_LEN : msgLen;
		memcpy(controlMsg, mqtt_msg, n);
		controlMsg[n] = '\0';
		controlLen = data->message->payloadlen;
		controlPending = 1;
	}
	else if (strcmp(mqtt_topic, topicBrightness) == 0) {
		size_t n = (msgLen > CTL_MAX_LEN) ? CTL_MAX_LEN : msgLen;
		memcpy(brightnessMsg, mqtt_msg, n);
		brightnessMsg[n] = '\0';
		brightnessLen = data->message->payloadlen;
		brightnessPending = 1;
	}
```

- [ ] **Step 4: Add helpers below `publishString`.**

```c
/*--------------------------------------------------------------------------
 * Log a security event: always to PuTTY, to the cloud at most once every
 * EVENT_MIN_GAP_S seconds (Adafruit IO free tier: 30 messages/minute)
 --------------------------------------------------------------------------*/
static void publishEvent(MQTTClient *client, const char *text)
{
	printf("SECURITY EVENT: %s\r\n", text);
	if (eventSent && (uint32_t)(uptimeSeconds - lastEventTime) < EVENT_MIN_GAP_S) {
		printf("(not sent to cloud: event throttle)\r\n");
		return;
	}
	eventSent = 1;
	lastEventTime = uptimeSeconds;
	publishString(client, topicEvents, text);
}

/*--------------------------------------------------------------------------
 * Subscribe to one topic and report the result
 --------------------------------------------------------------------------*/
static void subscribeTopic(MQTTClient *client, char *topic)
{
	int32_t ret = MQTTSubscribe(client, topic, QOS0, (subscribeMessageHandler));
	if (ret != MQSUCCESS) {
		printf("\n\rSubscribe to %s failed: %ld\r\n", topic, ret);
	}
	else {
		printf("\n\rSubscribed to %s\r\n", topic);
		MQTTYield(client, 500);
	}
}

/*--------------------------------------------------------------------------
 * Carry out a command that already passed validation and the rate limit
 --------------------------------------------------------------------------*/
static void applyCommand(MQTTClient *client, ctl_cmd_t cmd)
{
	switch (cmd) {
	case CMD_ARM:
		publishEvent(client, "ARMED");
		break;
	case CMD_DISARM:
		lockdown = 0;
		HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_RESET);
		publishEvent(client, "DISARMED");
		break;
	case CMD_LOCKDOWN:
		lockdown = 1;
		HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_SET);
		publishEvent(client, "LOCKDOWN - brightness control frozen");
		break;
	}
}
```

- [ ] **Step 5: Topics, PWM start, subscriptions and the BOOT event in `userApp()`.** In `userApp()`, add `char rejected[CTL_MAX_LEN + 1];` to the variable declarations at the top. Then replace everything from the line `//Feed keys - create these three feeds in Adafruit IO first` up to and including `publishString(&client, topicEvents, "Device booted - new security session");` with:

```c
	//Feed keys - create these six feeds in Adafruit IO first
	snprintf(topicTelemetry, sizeof(topicTelemetry), "%s/feeds/secure-telemetry", CloudBroker_Username);
	snprintf(topicVerified, sizeof(topicVerified), "%s/feeds/verified-temp", CloudBroker_Username);
	snprintf(topicEvents, sizeof(topicEvents), "%s/feeds/security-events", CloudBroker_Username);
	snprintf(topicTamper, sizeof(topicTamper), "%s/feeds/tamper-state", CloudBroker_Username);
	snprintf(topicControl, sizeof(topicControl), "%s/feeds/device-control", CloudBroker_Username);
	snprintf(topicBrightness, sizeof(topicBrightness), "%s/feeds/led-brightness", CloudBroker_Username);

	//LED1 brightness by PWM: 1 kHz, CCR1 0..1000 = 0..100 %, start off
	HAL_TIM_PWM_Start(&htim2, TIM_CHANNEL_1);
	__HAL_TIM_SET_COMPARE(&htim2, TIM_CHANNEL_1, 0);

	//Connect to Adafruit IO MQTT broker
	brokerConnect(&client);

	//Telemetry: the board verifies anything posted here (by us OR an attacker)
	subscribeTopic(&client, topicTelemetry);
	subscribeTopic(&client, topicControl);
	subscribeTopic(&client, topicBrightness);
	HAL_Delay(1000);

	//BOOT event: an unexpected reboot (e.g. someone cut the power) shows on the dashboard
	snprintf(textBuf, sizeof(textBuf), "BOOT session=%08lX", (unsigned long)sessionId);
	publishEvent(&client, textBuf);
	publishString(&client, topicTamper, "0");
```

- [ ] **Step 6: Use `publishEvent` for telemetry rejections.** In the `verifyPending` block, replace `publishString(&client, topicEvents, sec_result_str(lastResult));` with:

```c
				publishEvent(&client, sec_result_str(lastResult));
```

- [ ] **Step 7: Handle the dashboard messages in the main loop.** Add these two blocks inside `while(1)`, after the `verifyPending` block:

```c
		/*
		 * Dashboard button: validate -> rate limit -> act (or log the rejection)
		 */
		if (controlPending) {
			ctl_cmd_t cmd;
			ctl_result_t r;
			controlPending = 0;

			r = ctl_parse_command(controlMsg, controlLen, &cmd);
			if (r == CTL_OK && !ctl_rate_allow(&rateLimiter, uptimeSeconds)) r = CTL_RATE;

			if (r == CTL_OK) {
				applyCommand(&client, cmd);
			}
			else {
				ctl_sanitize(controlMsg, (controlLen > CTL_MAX_LEN) ? CTL_MAX_LEN : controlLen,
				             rejected, sizeof(rejected));
				snprintf(textBuf, sizeof(textBuf), "REJECT cmd '%s': %s", rejected, ctl_result_str(r));
				publishEvent(&client, textBuf);
			}
		}

		/*
		 * Dashboard slider: validate -> lockdown check -> rate limit -> set PWM duty
		 */
		if (brightnessPending) {
			uint8_t percent;
			ctl_result_t r;
			brightnessPending = 0;

			r = ctl_parse_brightness(brightnessMsg, brightnessLen, &percent);
			if (r == CTL_OK && lockdown) r = CTL_LOCKED;
			if (r == CTL_OK && !ctl_rate_allow(&rateLimiter, uptimeSeconds)) r = CTL_RATE;

			if (r == CTL_OK) {
				__HAL_TIM_SET_COMPARE(&htim2, TIM_CHANNEL_1, percent * 10);	//0..1000
				printf("LED1 brightness %u%%\r\n", percent);
			}
			else {
				ctl_sanitize(brightnessMsg, (brightnessLen > CTL_MAX_LEN) ? CTL_MAX_LEN : brightnessLen,
				             rejected, sizeof(rejected));
				snprintf(textBuf, sizeof(textBuf), "REJECT brightness '%s': %s", rejected, ctl_result_str(r));
				publishEvent(&client, textBuf);
			}
		}
```

- [ ] **Step 8: Build in CubeIDE.** Expect 0 errors and 0 new warnings.

- [ ] **Step 9: Test on the board,** with PuTTY open and the Adafruit IO feed pages open. Use each feed's **"+ Add Data"** to send a value by hand.

| Send | Feed | Expected result |
|---|---|---|
| (reset the board) | — | `BOOT session=XXXXXXXX` in security-events; the session is different after each reset |
| `50` | led-brightness | LED1 at about half brightness |
| `0` | led-brightness | LED1 off |
| `150` | led-brightness | `REJECT brightness '150': bad value` |
| `ARM` | device-control | `ARMED` |
| `arm` | device-control | `REJECT cmd 'arm': unknown` |
| `LOCKDOWN`, then `80` on led-brightness | both | LED2 on; `REJECT brightness '80': locked` |
| `DISARM` | device-control | LED2 off; the slider works again |
| `ARM` 6 times within 10 s | device-control | 6th → `REJECT cmd 'ARM': rate limit` in PuTTY. The cloud stream may skip some events because of the 4 s throttle, which is intended. |

Signed telemetry must still publish every 10 s.

- [ ] **Step 10: Commit**

```bash
git add Core/Src/userApp.c
git commit -m "userApp: device-control + led-brightness subscriptions with allowlist, rate limit, lockdown, event throttle, BOOT event"
```

---

### Task 5: Wire tamper detection (TIM6 interrupt → accelerometer → tamper-state)

**Files:**
- Modify: `Core/Src/userApp.c`

**Interfaces:**
- Consumes: Task 3 `tamper.h` API; `htim6` from Task 1; Task 4's `publishEvent`, `applyCommand` and `topicTamper`.

- [ ] **Step 1: Includes and globals.** Below `#include "control.h"`, add `#include "tamper.h"`. Below `extern TIM_HandleTypeDef htim2;`, add:

```c
extern TIM_HandleTypeDef htim6;	//100 ms tick for tamper polling
```

Below `static uint8_t eventSent = 0;`, add:

```c
//Tamper detection: TIM6 sets the flag, main loop reads the accelerometer
static volatile uint8_t tamperPoll = 0;
static tamper_t tamper;
```

- [ ] **Step 2: Add the TIM6 interrupt callback.** Put it below `HAL_GPIO_EXTI_Callback`:

```c
/*------------------------------------------------------------------
 * Timer callback - TIM6 runs every 100 ms
 * Only sets a flag: I2C reads are too slow for an interrupt
 ------------------------------------------------------------------*/
void HAL_TIM_PeriodElapsedCallback(TIM_HandleTypeDef *htim)
{
	if (htim->Instance == TIM6) {
		tamperPoll = 1;
	}
}
```

- [ ] **Step 3: Arm and disarm the detector in `applyCommand`.** Replace the whole `applyCommand` function with:

```c
static void applyCommand(MQTTClient *client, ctl_cmd_t cmd)
{
	int16_t xyz[3];

	switch (cmd) {
	case CMD_ARM:
		BSP_ACCELERO_AccGetXYZ(xyz);	//current position becomes "normal"
		tamper_arm(&tamper, xyz);
		publishEvent(client, "ARMED");
		break;
	case CMD_DISARM:
		if (tamper.tripped) {
			publishString(client, topicTamper, "0");	//only on change
		}
		tamper_disarm(&tamper);
		lockdown = 0;
		HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_RESET);
		publishEvent(client, "DISARMED");
		break;
	case CMD_LOCKDOWN:
		lockdown = 1;
		HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_SET);
		publishEvent(client, "LOCKDOWN - brightness control frozen");
		break;
	}
}
```

- [ ] **Step 4: Initialise the accelerometer and start TIM6.** In `userApp()`, directly after the `BSP_TSENSOR_Init` block, add:

```c
	//Accelerometer (LSM6DSL, I2C2) for physical tamper detection
	if (BSP_ACCELERO_Init() != ACCELERO_OK) {
		printf("Accelerometer init failed\r\n");
	}
	HAL_TIM_Base_Start_IT(&htim6);	//100 ms interrupt
```

- [ ] **Step 5: Shorten the MQTT wait so polling keeps up.** `MQTTYield(&client, 500)` blocks for up to 500 ms, so a 100 ms flag would only be handled about twice a second. In the `while(1)` loop, change that line to:

```c
		ret = MQTTYield(&client, 100);	//check for published messages from cloud - do not remove! (100 ms to keep up with tamper polling)
```

- [ ] **Step 6: Add the tamper check to the main loop.** Put this after the `brightnessPending` block:

```c
		/*
		 * Every 100 ms: read the accelerometer and check for tampering
		 */
		if (tamperPoll) {
			int16_t xyz[3];
			tamperPoll = 0;
			BSP_ACCELERO_AccGetXYZ(xyz);	//mg on each axis

			if (tamper_update(&tamper, xyz)) {
				snprintf(textBuf, sizeof(textBuf), "TAMPER x=%d y=%d z=%d", xyz[0], xyz[1], xyz[2]);
				publishEvent(&client, textBuf);
				publishString(&client, topicTamper, "1");
				for (int i = 0; i < 6; i++) {
					HAL_GPIO_TogglePin(LED2_GPIO_Port, LED2_Pin);
					HAL_Delay(100);
				}
				HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_SET);	//stays on until DISARM
			}
		}
```

- [ ] **Step 7: Build in CubeIDE.** Expect 0 errors.

- [ ] **Step 8: Test on the board.**

| Action | Expected result |
|---|---|
| Board flat, no ARM, shake it | Nothing happens (not armed) |
| `ARM`, then leave it still for 30 s | No alarm (no false positives) |
| `ARM`, then tap the desk once | No alarm (one reading filtered out) |
| `ARM`, then pick the board up and tilt it | Within about 0.5 s: `TAMPER x=.. y=.. z=..`, tamper-state `1`, LED2 blinks then stays on |
| Put it back down | Alarm stays on (latched) |
| `DISARM` | tamper-state `0`, LED2 off |
| Telemetry | Still publishes every 10 s; the slider still works |

If desk taps trigger the alarm, raise `TAMPER_THRESHOLD_MG` in `tamper.h` to 400 or 500. Rerun the host tests and rebuild.

- [ ] **Step 9: Commit**

```bash
git add Core/Src/userApp.c
git commit -m "userApp: TIM6 100ms accelerometer polling, latched tamper alarm, tamper-state feed"
```

---

### Task 6: Adafruit IO dashboard (you do this in the browser)

No code. The result is a dashboard you can demo.

- [ ] **Step 1:** Check that the 6 feeds exist, with these exact keys: `secure-telemetry`, `verified-temp`, `security-events`, `tamper-state`, `device-control`, `led-brightness`.
- [ ] **Step 2:** Go to Dashboards → New Dashboard and name it **"Secure IoT Node"**. Add these blocks:

| Block | Feed | Settings |
|---|---|---|
| Gauge | verified-temp | min 0, max 40, label "Verified temp °C" |
| Line chart | verified-temp | 1 hour history |
| Stream | security-events | show timestamps |
| Text | secure-telemetry | label "Last signed message" |
| Indicator | tamper-state | condition `= 1` → red, otherwise green |
| Momentary button ×3 | device-control | press values `ARM`, `DISARM`, `LOCKDOWN` |
| Slider | led-brightness | min 0, max 100, step 1 |

- [ ] **Step 3:** Press each button once and watch PuTTY. Each press must produce exactly **one** message. If a second, empty message appears on release, delete the button's *Release value*. Otherwise each press logs a harmless but noisy `REJECT cmd '': unknown`.
- [ ] **Step 4:** Make the dashboard layout fit one screen, then take a screenshot for the README and LinkedIn later.

---

### Task 7: Attack demo script (laptop)

**Files:**
- Create: `tools/attack_demo.py`

`tools/` is not in the firmware build.

- [ ] **Step 1: Write `tools/attack_demo.py`.**

```python
"""
attack_demo.py - plays the attacker against the Secure IoT Node.

1. REPLAY    - captures one genuine signed message and sends it again
2. FORGERY   - sends a fake temperature with a made-up signature
3. INJECTION - sends commands that are not on the allowlist

Credentials come from environment variables, never from this file:
    export AIO_USER=your_username
    export AIO_KEY=your_adafruit_io_key
Run:
    uv run --with "paho-mqtt>=2" tools/attack_demo.py
"""
import os
import sys
import time

import paho.mqtt.client as mqtt

USER = os.environ["AIO_USER"]
KEY = os.environ["AIO_KEY"]
TELEMETRY = f"{USER}/feeds/secure-telemetry"
CONTROL = f"{USER}/feeds/device-control"
BRIGHTNESS = f"{USER}/feeds/led-brightness"

captured = []  # the first genuine message we see


def on_message(client, userdata, msg):
    text = msg.payload.decode(errors="replace")
    if ";h=" in text and not captured:
        captured.append(text)
        print("Captured genuine message:", text)


client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
client.username_pw_set(USER, KEY)
client.on_message = on_message
client.connect("io.adafruit.com", 1883)
client.subscribe(TELEMETRY)
client.loop_start()  # handles network traffic in the background

print("Listening for a genuine message (board publishes every 10 s)...")
for _ in range(30):
    if captured:
        break
    time.sleep(1)
if not captured:
    sys.exit("Nothing captured - is the board running?")


def attack(name, topic, payload):
    print(f"\n[{name}] -> {topic.split('/')[-1]}: {payload}")
    client.publish(topic, payload)
    time.sleep(5)  # longer than the board's 4 s event throttle, so every rejection shows


# 1. Replay: an exact copy of a real message. The signature is valid, but the counter is old.
attack("REPLAY", TELEMETRY, captured[0])

# 2. Forgery: new temperature and a fresh counter, but we do not know the key,
#    so the signature (h=) is a guess.
fields = dict(part.split("=", 1) for part in captured[0].split(";"))
forged = f"t=999;c={int(fields['c']) + 1000};s={fields['s']};h={'0' * 64}"
attack("FORGERY", TELEMETRY, forged)

# 3. Injection: commands that are not on the allowlist
attack("INJECTION", CONTROL, "rm -rf /")
attack("OUT OF RANGE", BRIGHTNESS, "150")

print("\nDone - check PuTTY and the security-events stream.")
client.loop_stop()
client.disconnect()
```

- [ ] **Step 2: Run it** against the live board, from WSL:

```bash
export AIO_USER=...   # type these yourself; do not save them in a file
export AIO_KEY=...
uv run --with "paho-mqtt>=2" tools/attack_demo.py
```

Expected results in the security-events stream:
- `REJECTED - replay (old counter)`
- `REJECTED - forged/modified (bad signature)`
- `REJECT cmd 'rm -rf /': unknown`
- `REJECT brightness '150': bad value`

The gauge must **not** show 99.9.

- [ ] **Step 3: Commit**

```bash
git add tools/attack_demo.py
git commit -m "tools: attack demo script (replay, forgery, injection)"
```

---

### Task 8: Architecture diagram and submission package

**Files:**
- Create: `docs/architecture.md` (Mermaid source) and `docs/architecture.png`

- [ ] **Step 1: Write `docs/architecture.md`.**

````markdown
# Secure IoT Sensor Node - Architecture

```mermaid
flowchart LR
  subgraph Board["B-L475E-IOT01A1 (STM32L475VG)"]
    HTS221["HTS221 temp<br/>(I2C2)"] --> SIGN["HMAC-SHA256 sign<br/>counter + RNG session"]
    ACC["LSM6DSL accelerometer<br/>(I2C2)"] --> TAMP["Tamper detector"]
    TIM6["TIM6 IRQ 100 ms"] -.flag.-> TAMP
    RTC["RTC wake-up IRQ 1 s"] -.flag.-> SIGN
    BTN["User button EXTI13 IRQ"] -.flag.-> SIGN
    VER["Verify: MAC, session, counter"]
    CTL["Allowlist + rate limit<br/>+ lockdown"]
    CTL --> PWM["TIM2_CH1 PWM -> LED1"]
    VER --> LED2["LED2 alarm (GPIO)"]
    TAMP --> LED2
    WIFI["ISM43362 WiFi<br/>(SPI3, EXTI1 IRQ)"]
    UART["USART1 -> PuTTY log"]
  end
  subgraph AIO["Adafruit IO (MQTT 1883)"]
    F1[(secure-telemetry)]
    F2[(verified-temp)]
    F3[(security-events)]
    F4[(tamper-state)]
    F5[(device-control)]
    F6[(led-brightness)]
  end
  SIGN -- publish --> F1
  F1 -- subscribe --> VER
  VER -- publish --> F2
  VER -- publish --> F3
  TAMP -- publish --> F4
  TAMP -- publish --> F3
  F5 -- subscribe --> CTL
  F6 -- subscribe --> CTL
  ATT["Attacker script"] -. replay / forgery .-> F1
  DASH["Dashboard"] --> F5
  DASH --> F6
```

**Interrupts:** RTC wake-up (1 s), TIM6 update (100 ms), EXTI13 (button), EXTI1 (WiFi).
**Peripherals:** I2C2, SPI3, USART1, RTC, RNG, TIM2 (PWM), TIM6, GPIO.
**Published feeds (4):** secure-telemetry, verified-temp, security-events, tamper-state.
**Subscribed feeds (3):** secure-telemetry, device-control, led-brightness.
````

- [ ] **Step 2: Render it to PNG.**

```bash
sed -n '/```mermaid/,/^```$/p' docs/architecture.md | sed '1d;$d' > /tmp/arch.mmd
npx -y @mermaid-js/mermaid-cli -i /tmp/arch.mmd -o docs/architecture.png -w 1800 -b white
```

Open the PNG and check that it is readable.

- [ ] **Step 3: Build the submission zip without secrets.** Untracked files, including the three secret headers, are excluded automatically:

```bash
git add docs/architecture.md docs/architecture.png
git commit -m "docs: architecture diagram"
git archive --format=zip -o /mnt/c/Users/aweso/Downloads/Secure_IoT_Node_submission.zip HEAD
unzip -l /mnt/c/Users/aweso/Downloads/Secure_IoT_Node_submission.zip | grep -iE 'secret|credential'; echo "must print nothing above"
```

- [ ] **Step 4:** Upload the zip and `architecture.png` to Moodle before Monday's lab.

---

## Demo script (Monday, about 5 minutes)

1. Show the dashboard. Signed messages appear in the text block and the gauge shows the verified temperature. Explain HMAC, the counter and the session ID.
2. Run the attack script. Show the replay and forgery being rejected live in the stream and in PuTTY.
3. Move the slider so LED1 dims. Press LOCKDOWN; the slider is now rejected. Press DISARM.
4. Press ARM, then pick up the board. The tamper indicator turns red and LED2 turns on. Press DISARM.
5. Show the diagram: 3 interrupt types, 8 peripherals, 4 published and 3 subscribed feeds.

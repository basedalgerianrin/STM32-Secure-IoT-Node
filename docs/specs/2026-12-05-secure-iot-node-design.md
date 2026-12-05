# Secure IoT Sensor Node: Design Spec

**Date:** 2026-12-05
**Demo:** Monday 2026-12-07, lab session
**Board:** B-L475E-IOT01A1 (STM32L475VG), FW_L4 V1.18.2, CubeMX 6.17.0, CubeIDE 2.1.1. Never update these.

## 1. Goal

An STM32 sensor node that sends signed telemetry to Adafruit IO over WiFi/MQTT. It detects forged and replayed messages, accepts only strictly validated commands from a dashboard, and raises an alarm on physical tampering. It is built for the module mini-project (30%) and as a portfolio piece.

## 2. Starting point (already working)

- `security.c`: HMAC-SHA256 written from scratch, a message counter, an RNG session ID and a constant-time compare.
  - Message format: `t=<temp tenths>;c=<counter>;s=<session hex>;h=<64 hex HMAC>`
- `userApp.c`:
  - Publishes `secure-telemetry`, `verified-temp` and `security-events`.
  - Subscribes to `secure-telemetry` and verifies every message.
- Interrupts: RTC wake-up (1 s) and EXTI (user button, WiFi data line).
- Peripherals: UART1, I2C2 (HTS221), SPI3 (WiFi), RTC, RNG, GPIO.

## 3. Additions

### 3.1 Hardware configuration (CubeMX)

| Change | Setting | Used for |
|---|---|---|
| PA5 changed to TIM2_CH1 | PWM at 1 kHz, ARR 999, so CCR1 = brightness × 10 | Brightness of LED1 (on-board, green) |
| TIM6 enabled | 100 ms update interrupt (Lab 3 settings) | Accelerometer polling for tamper |

PA5 is currently labelled `SPI1_SCK`, but SPI1 is not enabled, so reassigning the pin breaks nothing. LED2 (PB14) remains the alarm LED.

### 3.2 Feeds (6 of the 10 Adafruit allows)

| Feed | Direction | Content |
|---|---|---|
| `secure-telemetry` | publish + subscribe | Signed temperature message |
| `verified-temp` | publish | Temperature after the signature check passes |
| `security-events` | publish | Text log, e.g. `REJECT replay`, `TAMPER`, `REJECT cmd 'FOO'` |
| `tamper-state` | publish | `1` alarm / `0` clear, sent only when it changes |
| `device-control` | subscribe | `ARM`, `DISARM`, `LOCKDOWN` |
| `led-brightness` | subscribe | `0`–`100` |

That makes 4 published feeds (the brief asks for 3 or more) and 3 subscribed feeds (2 or more).

### 3.3 Command handling (`device-control`)

Commands are checked strictly against an allowlist:

1. If the message is longer than 16 bytes, reject it as `too long`.
2. If it is not exactly `ARM`, `DISARM` or `LOCKDOWN`, reject it as `unknown`. Matching is exact and case-sensitive.
3. If the rate limit is exceeded, reject it as `rate`. The limit is 5 commands per 10-second window, counted on the RTC 1 s tick and shared by both control feeds.

Each command's effect:

- **ARM:** the tamper alarm is enabled.
- **DISARM:** the alarm is disabled, the tamper state is cleared and lockdown is released.
- **LOCKDOWN:** LED2 stays on and `led-brightness` is refused until DISARM.

### 3.4 Brightness handling (`led-brightness`)

- The message must be 1 to 3 characters, all digits, with a value from 0 to 100. Anything else is rejected as `bad value`.
- During lockdown it is rejected as `locked`.
- If accepted, `TIM2->CCR1 = value * 10`.

### 3.5 Tamper detection

Threat covered: the device is physically moved, picked up or tilted, for example to steal it, open it, or attach a debugger.

1. On ARM, the board reads the LSM6DSL accelerometer once (BSP driver, values in mg) and stores the reading as the reference.
2. The TIM6 interrupt (every 100 ms) sets a flag only; no I2C is done inside the interrupt. The main loop then reads the accelerometer and compares each axis with the reference.
3. Tampering is declared when any axis differs from the reference by more than 300 mg on 2 readings in a row (200 ms). The threshold is tuned on the real board. A single reading over the threshold is ignored, so a bump to the desk does not trigger it.
4. On tamper, the node:
   - sets the tamper state,
   - publishes `tamper-state=1` and `security-events: TAMPER x=.. y=.. z=..`,
   - blinks LED2.
5. The alarm latches until DISARM. Putting the board back down does not clear it.

### 3.6 Boot event (power-cut visibility)

Known weakness: cutting the power defeats the tamper alarm, because there is no battery. To make that visible, the node publishes `BOOT session=<hex>` to `security-events` once after connecting. An unexpected reboot then appears in the dashboard log.

### 3.7 Rules shared by all handlers

- MQTT callbacks only copy the message and set a flag. All work and publishing happen in the main loop, following the existing `verifyPending` pattern.
- Every input is length-checked before it is copied into a buffer.
- Messages to `security-events` are limited to 1 every 4 seconds, so the total stays under Adafruit's 30 messages a minute: at most 15 events plus about 12 telemetry messages. Events that are throttled still appear in PuTTY.
- Rejected input is echoed into the log only after sanitising: it is cut to 16 characters and any non-printable character is replaced with `?`. This stops log injection.

## 4. Dashboard (Adafruit IO)

| Block | Feed |
|---|---|
| Gauge and line chart | verified-temp |
| Stream (security log) | security-events |
| Text (latest signed message) | secure-telemetry |
| Indicator | tamper-state |
| Three buttons: ARM, DISARM, LOCKDOWN | device-control |
| Slider (0–100) | led-brightness |

## 5. Attack demo script (laptop, Python + paho-mqtt)

The script connects to Adafruit IO with your account and attacks the `secure-telemetry` feed:

1. **Replay:** it captures a real signed message and publishes it again. The board should log `REJECT replay`.
2. **Forgery:** it publishes `t=999` with a made-up HMAC. The board should log `REJECT bad MAC`.
3. **Injection:** it sends `rm -rf` to `device-control` and `150` to `led-brightness`. Both should be rejected.

Credentials are read from environment variables and are never written in the script.

## 6. Testing (each item must pass before the demo)

- [ ] The build has 0 errors in CubeIDE.
- [ ] PuTTY shows a signed publish every 10 s, and verified-temp appears on the gauge.
- [ ] The slider changes LED1 brightness smoothly, and the slider at 0 turns LED1 off.
- [ ] ARM, then shaking the board, turns tamper on in the indicator, adds `TAMPER` to the log and blinks LED2. DISARM clears it.
- [ ] Pressing the reset button produces a `BOOT session=...` entry in the dashboard log, with a new session ID.
- [ ] During LOCKDOWN the slider is rejected and the rejection is logged.
- [ ] Clicking buttons rapidly (more than 5 times in 10 s) triggers a `REJECT rate` log entry.
- [ ] Each of the three attack-script steps is rejected on the board and on the dashboard.
- [ ] Running for 10 minutes gives no Adafruit throttle warning.

## 7. Deliverables before Monday

- Code upload, with the three secret headers removed.
- An architecture diagram showing the pub/sub feeds, peripherals and interrupts.

## 8. Out of scope (Stage 2, after the demo)

TLS on 8883, signed commands, a threat-model document, a GitHub README and a LinkedIn video.

# STM32 Secure IoT Node

Embedded Systems mini-project, ATU, Dec 2026 - Sami Hammar

An STM32 board that sends signed temperature readings to Adafruit IO over MQTT, only accepts safe commands from the cloud, and raises an alarm if the board is moved.

![Architecture diagram](docs/architecture.png)

Editable diagram: [docs/architecture.drawio](docs/architecture.drawio) (open in draw.io / diagrams.net). More detail in [docs/architecture.md](docs/architecture.md).

## Hardware

- B-L475E-IOT01A1 Discovery kit (STM32L475VG)
- Sensors on the board: HTS221 (temperature), LSM6DSL (accelerometer)
- WiFi module on the board (ISM43362, SPI3)
- STM32CubeIDE 2.1.1, STM32CubeMX 6.17.0

## What it does

**Signed telemetry.** Every 10 s the board publishes the temperature as
`t=<temp x10>;c=<counter>;s=<session id>;h=<signature>`.
`h` is an HMAC-SHA256 signature, so a fake or changed message is rejected.
`c` goes up every message and `s` is random every boot, so an old message sent again is rejected.
The board subscribes to its own telemetry feed and checks each message. Good ones go to `verified-temp`, bad ones to `security-events`.

**Command checks.** Commands from the dashboard go through:

- an allowlist: only `ARM`, `DISARM` and `LOCKDOWN` (exact match)
- a range check: brightness must be 0 to 100, digits only
- a rate limit per feed
- `LOCKDOWN`: brightness control is frozen until `DISARM`

Rejected commands are logged to `security-events` with non-printable characters replaced by `?`.

**Tamper alarm.** After `ARM`, the accelerometer is read every 100 ms. If any axis moves more than 300 mg for 2 readings in a row, the alarm trips: LED2 flashes then stays on, and `tamper-state` goes to 1. It stays on until `DISARM`.

**Interrupts.** RTC wake-up (1 s), TIM6 (100 ms), blue button (EXTI13) and WiFi (EXTI1). Each one only sets a flag; the main loop does the work.

## Feeds

| Feed | Direction |
|---|---|
| secure-telemetry | publish + subscribe |
| verified-temp | publish |
| security-events | publish |
| tamper-state | publish |
| device-control | subscribe |
| led-brightness | subscribe |

## Setup

The secret files are not in this repo (see `.gitignore`). Create them in `Core/Inc/` before building:

- `SecretKey.h` - `#define SECRET_KEY "..."` (random string, 32+ characters)
- `CloudBrokerCredentials.h` - Adafruit IO host, port, username, key and client ID
- `Wifi_Credentials.h` - `SSID` and `PASSWORD`

Then open the project in STM32CubeIDE, build, and flash the board.

## Tests

The command checks and the tamper logic have no HAL code, so they are tested on the laptop:

```
gcc -Wall -Wextra -I Core/Inc tests/test_host.c Core/Src/control.c Core/Src/tamper.c -o tests/run_tests && ./tests/run_tests
```

## Attack demo

`tools/attack_demo.py` plays the attacker: it replays a real signed message, sends a forged one, sends `rm -rf /` to device-control and 150 to led-brightness. The board rejects all four and logs them to `security-events`.

```
export AIO_USER=your_username
export AIO_KEY=your_adafruit_io_key
uv run --with "paho-mqtt>=2" tools/attack_demo.py
```

## Code

| File | What it does |
|---|---|
| `Core/Src/userApp.c` | main loop: WiFi, MQTT, publishing, commands, tamper alarm |
| `Core/Src/security.c` | signing and checking messages (HMAC-SHA256, counter, session id) |
| `Core/Src/control.c` | allowlist, brightness check, rate limiter, log sanitising |
| `Core/Src/tamper.c` | tamper detection |
| `tests/test_host.c` | host unit tests |
| `tools/attack_demo.py` | attack demo |
| `tools/diagram.py` | makes the architecture diagram |

Based on the lab template project; template code is credited in the file headers.

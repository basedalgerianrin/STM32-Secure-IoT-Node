# Secure IoT Node - Architecture

Sami Hammar, Embedded Systems mini-project, Dec 2026

![Architecture diagram](architecture.png)

Editable version: `architecture.drawio` (open in draw.io / diagrams.net). Made with `tools/diagram.py`, which writes `architecture.svg` and `architecture.drawio`; the PNG is a screenshot of the SVG.

**Colours:** red = interrupt, blue = peripheral, grey = my code, green = MQTT feed, yellow = dashboard widget.
Dashed red arrows: the interrupt only sets a flag, the main loop does the work.

**Interrupts (3 types):** RTC wake-up (1 s), TIM6 timer (100 ms), EXTI (blue button EXTI13, WiFi EXTI1).

**Peripherals (8):** I2C2 (HTS221, LSM6DSL), SPI3 (WiFi), USART1, RTC, RNG, TIM2 (PWM), TIM6, GPIO (LED2).

**Published feeds (4):** secure-telemetry, verified-temp, security-events, tamper-state.

**Subscribed feeds (3):** secure-telemetry, device-control, led-brightness.

**Attacks (tools/attack_demo.py):** replayed and forged telemetry, `rm -rf /` on device-control,
150 on led-brightness. The board rejects all four and logs them to security-events.

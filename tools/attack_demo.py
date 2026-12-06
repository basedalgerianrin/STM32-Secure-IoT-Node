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

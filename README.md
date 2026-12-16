# TinyTuyaBLE

A standalone Python client for local control of already bound Tuya Bluetooth LE v3 devices. The API follows a subset of [TinyTuya](https://github.com/jasonacox/tinytuya). This independent project uses Bleak and cryptography and does not require TinyTuya, a Wi-Fi connection or a Tuya cloud session at runtime.

## Installation

Use Python 3.11 or newer and a working Bluetooth adapter. Development and hardware tests use Linux BlueZ.

```sh
git clone git@github.com:mike-barrow/TinyTuyaBLE.git
cd TinyTuyaBLE
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
python -m unittest
```

## Read a device

Supply the Tuya device ID, Bluetooth address and 16-character local key from your own device. The Bluetooth address can differ from the Wi-Fi MAC. Keep the key out of source control.

```python
import os
from tinytuya_ble import OutletDevice

with OutletDevice(
    os.environ["TUYA_DEVICE_ID"],
    os.environ["TUYA_BLE_ADDRESS"],
    os.environ["TUYA_LOCAL_KEY"],
    required_dps=[1],
) as device:
    print(device.status()["dps"])
```

Reuse the client to keep one authenticated connection open. Calls are synchronous and serialized. Use a context manager or call `close()`. The client reconnects on demand and can retry a failed read once. Initial discovery waits up to 15 seconds. The optional `required_dps` lists the IDs that must be present before a status request returns. Leave it empty to return the first nonempty supported report.

## Controls

Only send commands to known writable data points. These examples describe separate operations.

| Method | Behaviour |
| --- | --- |
| `Device.status()` | Request fresh data with decimal string IDs under `dps` |
| `Device.set_value(9, 60)` | Submit a numeric data point |
| `Device.set_multiple_values({1: False, 9: 10})` | Submit both values in one command |
| `OutletDevice.turn_on(1)` or `turn_off(1)` | Set a boolean outlet |
| `OutletDevice.set_status(True, switch=1)` | Set an explicit boolean state |

A write submits a command. Check the next status report to verify the result. A failed write is never automatically replayed. Boolean and unsigned 32-bit integer writes are supported, up to 82 encoded bytes per command. Reports decode booleans, numbers, enums and bitmaps. The device determines the meaning of each ID.

## Compatibility

Tested with the ANTELA SPS-W-TY-PM-UK-RY using Tuya BLE 3.3. Other devices must have compatible advertising, authentication and data point formats. This library does not register new devices or provision Wi-Fi. For named sockets, countdowns, power readings and a dashboard see [TuyaPowerStrip](https://github.com/mike-barrow/TuyaPowerStrip).

## Licence and credits

[MIT](LICENSE). The protocol implementation draws on [tuya-ble](https://pypi.org/project/tuya-ble/). See [NOTICE.md](NOTICE.md) for its MIT notice.

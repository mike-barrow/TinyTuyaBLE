"""Bluetooth session management for paired Tuya v3 peripherals."""

import asyncio
import hashlib
import secrets
import struct
import threading
from contextlib import suppress

from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .protocol import ADVERT, SERVICE, crc, info_request, parse_info, receive


def identifier(adv):
    product = adv.service_data.get(ADVERT, b"")[1:]
    encoded = adv.manufacturer_data.get(2000, b"")[6:]
    if len(product) != 16 or len(encoded) != 16:
        return None
    key = hashlib.md5(product).digest()
    dec = Cipher(algorithms.AES(key), modes.CBC(key)).decryptor()
    uuid = dec.update(encoded) + dec.finalize()
    return uuid if uuid.isalnum() else None


def decode(frame, key, flag):
    if len(frame) < 33 or frame[0] != flag or len(frame) % 16 != 1:
        raise ValueError("Invalid Tuya frame")
    dec = Cipher(algorithms.AES(key), modes.CBC(frame[1:17])).decryptor()
    raw = dec.update(frame[17:]) + dec.finalize()
    seq, reply, code, length = struct.unpack_from(">IIHH", raw)
    end = 12 + length
    if end + 2 > len(raw) or crc(raw[:end]) != raw[end : end + 2]:
        raise ValueError("Invalid Tuya checksum")
    return seq, reply, code, raw[12:end]


def packets(key, seq, code, data=b"", reply=0):
    raw = struct.pack(">IIHH", seq, reply, code, len(data)) + data
    raw += crc(raw)
    iv = secrets.token_bytes(16)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    frame = b"\x05" + iv + enc.update(raw + bytes(-len(raw) % 16)) + enc.finalize()
    yield bytes([0, len(frame), 0x30]) + frame[:17]
    for i, start in enumerate(range(17, len(frame), 19), 1):
        yield bytes([i]) + frame[start : start + 19]


def datapoints(data):
    """Decode Tuya v3 boolean, measurement, enum and bitmap values."""
    result = {}
    while data:
        if len(data) < 3 or len(data) < 3 + data[2]:
            raise ValueError("Invalid data point")
        dp, kind, n = data[:3]
        value = data[3 : 3 + n]
        data = data[3 + n :]
        if kind == 1 and n == 1 and value[0] in (0, 1):
            result[str(dp)] = bool(value[0])
        elif kind in (2, 4, 5) and n in (1, 2, 4):
            result[str(dp)] = int.from_bytes(value, "big")
    return result


class _Session:
    """All BLE operations run on one event loop, including idle notifications."""

    def __init__(self, address, device_id, key, required_dps):
        self.address = address.upper()
        self.device_id = device_id.encode()
        self.local = key[:6].encode()
        self.required_dps = set(required_dps)
        self.client = None
        self.reader = None
        self.match = None

    async def discover(self):
        ready = asyncio.Event()

        def observe(device, adv):
            if device.address.upper() != self.address:
                return
            flags = adv.manufacturer_data.get(2000, b"")
            if len(flags) >= 6 and flags[0] & 128 and flags[1] == 3:
                uuid = identifier(adv)
                if uuid:
                    self.match = (device, uuid)
                    ready.set()

        async with BleakScanner(observe):
            await asyncio.wait_for(ready.wait(), 15)

    async def send(self, code, data=b"", reply=0):
        async with self.transmit:
            self.sequence += 1
            for packet in packets(self.key, self.sequence, code, data, reply):
                await self.client.write_gatt_char(self.write, packet, response=False)
            return self.sequence

    async def listen(self):
        while True:
            seq, reply, code, data = decode(await receive(self.inbox), self.key, 5)
            if code == 0x8001:
                values = datapoints(data)
                await self.send(code, reply=seq)
                if self.pending is not None:
                    self.pending.put_nowait(values)
            elif code == 2 and data and data[0]:
                raise ValueError("Data point command rejected")

    async def connect(self):
        if not self.match:
            await self.discover()
        device, uuid = self.match
        self.inbox = asyncio.Queue()
        self.pending = None
        self.sequence = 1
        self.transmit = asyncio.Lock()
        self.client = BleakClient(device, timeout=12)
        await self.client.connect()
        service = self.client.services.get_service(SERVICE)
        if not service or not all(
            service.get_characteristic(c) for c in ("2b10", "2b11")
        ):
            raise ValueError("Missing Tuya service")
        self.write = service.get_characteristic("2b11")
        inbox = self.inbox
        await self.client.start_notify(
            service.get_characteristic("2b10"), lambda _, d: inbox.put_nowait(bytes(d))
        )
        login = hashlib.md5(self.local).digest()
        for packet in info_request(login):
            await self.client.write_gatt_char(self.write, packet, response=False)
        frame = await receive(inbox)
        if not parse_info(login, frame)["bound"]:
            raise ValueError("Device is unbound")
        info = decode(frame, login, 4)[3]
        self.key = hashlib.md5(self.local + info[6:12]).digest()
        await self.send(1, (uuid + self.local + self.device_id).ljust(44, b"\0"))
        while True:
            seq, reply, code, data = decode(await receive(inbox), self.key, 5)
            if code == 1 and reply == 2:
                if data not in (b"\x00", b"\x02"):
                    raise ValueError("Tuya login rejected")
                break
            if code == 0x8001:
                await self.send(code, reply=seq)
        self.reader = asyncio.create_task(self.listen())

    async def disconnect(self):
        if self.reader:
            self.reader.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await self.reader
            self.reader = None
        if self.client:
            with suppress(Exception):
                await asyncio.wait_for(self.client.disconnect(), 4)
            self.client = None

    async def snapshot(self):
        self.pending = asyncio.Queue()
        try:
            await self.send(3)
            state = {}
            while True:
                next_report = asyncio.create_task(self.pending.get())
                try:
                    done, _ = await asyncio.wait(
                        (next_report, self.reader), return_when=asyncio.FIRST_COMPLETED
                    )
                    if self.reader in done:
                        self.reader.result()
                        raise RuntimeError("Notification reader stopped")
                    state.update(next_report.result())
                finally:
                    next_report.cancel()
                if state and self.required_dps.issubset(state):
                    return state
        finally:
            self.pending = None

    async def run(self, change=None):
        for attempt in range(2):
            try:
                if (
                    not self.client
                    or not self.client.is_connected
                    or self.reader.done()
                ):
                    await self.disconnect()
                    async with asyncio.timeout(35):
                        await self.connect()
                async with asyncio.timeout(5):
                    if change:
                        await self.send(2, change)
                        return
                    return await self.snapshot()
            except (BleakError, OSError, ValueError, RuntimeError, TimeoutError) as exc:
                discovery_timeout = self.match is None and isinstance(exc, TimeoutError)
                await self.disconnect()
                self.match = None
                if attempt or change or discovery_timeout:
                    raise RuntimeError(
                        f"Bluetooth unavailable ({type(exc).__name__})"
                    ) from exc
                await asyncio.sleep(0.3)


def point_id(value):
    if (
        type(value) not in (str, int)
        or not str(value).isdecimal()
        or not 1 <= int(value) <= 255
        or str(int(value)) != str(value)
    ):
        raise ValueError("Data point ID must be an integer from 1 to 255")
    return int(value)


def encode_values(values):
    encoded = bytearray()
    seen = set()
    for dp, value in values.items():
        number = point_id(dp)
        if number in seen:
            raise ValueError("Duplicate data point")
        seen.add(number)
        if type(value) is bool:
            encoded.extend([number, 1, 1, int(value)])
        elif type(value) is int and 0 <= value <= 0xFFFFFFFF:
            encoded.extend([number, 2, 4])
            encoded.extend(value.to_bytes(4, "big"))
        else:
            raise ValueError("Expected a boolean or unsigned 32-bit integer")
    # Outgoing messages use a single-byte frame length.
    if not encoded or len(encoded) > 82:
        raise ValueError("Supply 1–82 encoded bytes in a single write")
    return bytes(encoded)


class Device:
    """Persistent, serialized Tuya BLE client. Call close() or use a with block."""

    def __init__(self, device_id, address, local_key, *, required_dps=()):
        if (
            not device_id
            or not address
            or len(local_key.encode()) != 16
            or len(device_id.encode()) > 22
        ):
            raise ValueError("Invalid Tuya credentials or address")
        self._session = _Session(
            address, device_id, local_key, {str(point_id(dp)) for dp in required_dps}
        )
        self._lock = threading.Lock()
        self._closed = False
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, daemon=True, name="TinyTuyaBLE"
        )
        self._thread.start()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _call(self, change=None):
        with self._lock:
            if self._closed:
                raise RuntimeError("Bluetooth device is closed")
            return asyncio.run_coroutine_threadsafe(
                self._session.run(change), self._loop
            ).result()

    def status(self):
        """Request fresh values. Keys inside dps are decimal strings."""
        return {"dps": self._call()}

    def set_multiple_values(self, values):
        """Submit one write. Read status afterwards to verify the physical state."""
        self._call(encode_values(values))

    def set_value(self, dp, value):
        self.set_multiple_values({dp: value})

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                asyncio.run_coroutine_threadsafe(
                    self._session.disconnect(), self._loop
                ).result()
            finally:
                self._loop.call_soon_threadsafe(self._loop.stop)
                self._thread.join()
                self._loop.close()


class OutletDevice(Device):
    """Convenience methods for known boolean switch data points."""

    def set_status(self, on, switch=1):
        if type(on) is not bool:
            raise ValueError("Expected a boolean switch state")
        self.set_value(switch, on)

    def turn_on(self, switch=1):
        self.set_status(True, switch)

    def turn_off(self, switch=1):
        self.set_status(False, switch)

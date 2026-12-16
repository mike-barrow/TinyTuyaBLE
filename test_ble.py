import struct
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from tinytuya_ble.protocol import crc, info_request, parse_info


class TestInfo(unittest.TestCase):
    def test_info_only(self):
        self.assertEqual(crc(b"123456789").hex(), "4b37")
        key = bytes(16)
        first, second = info_request(key)
        self.assertEqual(first[:4], bytes.fromhex("00213004"))
        self.assertEqual(second[0], 1)
        dec = Cipher(algorithms.AES(key), modes.CBC(first[4:])).decryptor()
        header = dec.update(second[1:]) + dec.finalize()
        self.assertEqual(struct.unpack(">IIHH", header[:12]), (1, 0, 0, 0))
        self.assertEqual(header[12:14], crc(header[:12]))

    def test_info_response(self):
        key = bytes(16)
        payload = bytes([1, 2, 3, 0, 0, 1]) + bytes(40)
        msg = struct.pack(">IIHH", 12, 1, 0, len(payload)) + payload
        enc = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
        frame = (
            b"\x04" + bytes(16) + enc.update(msg + crc(msg) + bytes(4)) + enc.finalize()
        )
        self.assertEqual(
            parse_info(key, frame),
            {"firmware": "1.2", "protocol": "3.0", "bound": True},
        )
        with self.assertRaises(ValueError):
            parse_info(key, frame[:-1])
        with self.assertRaises(ValueError):
            parse_info(bytes(range(16)), frame)


class TestBluetoothSession(unittest.IsolatedAsyncioTestCase):
    async def test_three_switches(self):
        import asyncio

        from tinytuya_ble.device import datapoints as sockets
        from tinytuya_ble.device import decode, packets
        from tinytuya_ble.protocol import receive

        key = bytes(range(16))
        data = bytes.fromhex("030101010201010001010101")
        queue = asyncio.Queue()
        for chunk in packets(key, 7, 0x8001, data):
            queue.put_nowait(chunk)
        frame = await receive(queue)
        self.assertEqual(decode(frame, key, 5), (7, 0, 0x8001, data))
        self.assertEqual(sockets(data), {"1": True, "2": False, "3": True})
        with self.assertRaises(ValueError):
            sockets(data[:-1])

    async def test_large_frame(self):
        import asyncio

        from tinytuya_ble.protocol import receive

        queue = asyncio.Queue()
        data = bytes(range(129))
        queue.put_nowait(bytes.fromhex("00810134") + data[:16])
        for index, offset in enumerate(range(16, 129, 19), 1):
            queue.put_nowait(bytes([index]) + data[offset : offset + 19])
        self.assertEqual(await receive(queue), data)

    async def test_simulated_socket_change(self):
        import hashlib
        from types import SimpleNamespace
        from unittest.mock import patch

        from tinytuya_ble.device import OutletDevice, decode, packets

        local = b"abcdef"
        login = hashlib.md5(local).digest()
        session = hashlib.md5(local + bytes(6)).digest()
        changes = []

        class Scanner:
            def __init__(self, observe):
                observe(
                    SimpleNamespace(address="AA:BB:CC:DD:EE:FF"),
                    SimpleNamespace(manufacturer_data={2000: b"\x89\x03" + bytes(20)}),
                )

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                pass

        class Client:
            def __init__(self, *args, **kwargs):
                self.services = self
                self.values = bytearray.fromhex("010101010201010103010101")

            async def connect(self):
                self.is_connected = True
                connections.append(self)

            async def disconnect(self):
                self.is_connected = False

            def get_service(self, uuid):
                return self

            def get_characteristic(self, uuid):
                return uuid

            async def start_notify(self, char, callback):
                self.callback = callback

            async def write_gatt_char(self, char, packet, response):
                if packet[0] == 0:
                    self.size = packet[1]
                    self.buf = packet[3:]
                else:
                    self.buf += packet[1:]
                if len(self.buf) != self.size:
                    return
                if self.buf[0] == 4:
                    data = bytes([1, 0, 3, 3, 0, 1]) + bytes(40)
                    msg = struct.pack(">IIHH", 1, 1, 0, len(data)) + data
                    enc = Cipher(
                        algorithms.AES(login), modes.CBC(bytes(16))
                    ).encryptor()
                    frame = (
                        bytes([4])
                        + bytes(16)
                        + enc.update(msg + crc(msg) + bytes(4))
                        + enc.finalize()
                    )
                    self.callback(None, bytes([0, len(frame), 48]) + frame)
                    return
                seq, reply, code, data = decode(self.buf, session, 5)
                if code == 1:
                    chunks = packets(session, 1, 1, b"\x02", seq)
                elif code == 2:
                    changes.append(data)
                    self.values[3] = data[3]
                    if len(data) > 4:
                        self.timer = data[4:]
                    chunks = packets(session, 2, 2, b"\x00", seq)
                elif code == 3:
                    chunks = packets(
                        session,
                        3,
                        0x8001,
                        bytes(self.values)
                        + getattr(
                            self,
                            "timer",
                            bytes.fromhex(
                                "09020400000000120204000000fa130204000001f41402040000092b"
                            ),
                        ),
                    )
                else:
                    return
                for chunk in chunks:
                    self.callback(None, chunk)

        connections = []
        with patch.multiple(
            "tinytuya_ble.device",
            BleakScanner=Scanner,
            BleakClient=Client,
            identifier=lambda _: bytes(16),
        ):
            with OutletDevice(
                "x" * 22,
                "AA:BB:CC:DD:EE:FF",
                "abcdef0123456789",
                required_dps=[1, 2, 3],
            ) as device:
                self.assertTrue(device.status()["dps"]["1"])
                device.turn_off(1)
                self.assertFalse(device.status()["dps"]["1"])
                self.assertEqual(len(connections), 1)
                connections[0].is_connected = False
                self.assertTrue(device.status()["dps"]["1"])
                self.assertEqual(len(connections), 2)
                self.assertEqual(device.status()["dps"]["19"], 500)
                device.set_multiple_values({1: False, "9": 10})
                self.assertEqual(device.status()["dps"]["9"], 10)
            self.assertFalse(connections[-1].is_connected)
            device.close()
            with self.assertRaises(RuntimeError):
                device.status()
        self.assertEqual(
            changes,
            [bytes.fromhex("01010100"), bytes.fromhex("010101000902040000000a")],
        )


class TestWrites(unittest.TestCase):
    def test_invalid(self):
        from tinytuya_ble.device import encode_values

        for values in (
            {},
            {0: True},
            {256: True},
            {1: True, "1": False},
            {1: 2**32},
            {1: 1.5},
            {1: -1},
            {1: "True"},
            {i: 1 for i in range(1, 13)},
        ):
            with self.assertRaises(ValueError):
                encode_values(values)

    def test_single_value(self):
        from tinytuya_ble.device import encode_values

        self.assertEqual(encode_values({5: True}), bytes.fromhex("05010101"))
        self.assertEqual(encode_values({8: 60}), bytes.fromhex("0802040000003c"))

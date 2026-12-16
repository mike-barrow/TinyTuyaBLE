"""Tuya v3 BLE framing. Protocol reference https://github.com/PlusPlus-ua/tuya_ble"""

import asyncio
import hashlib
import secrets
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def crc(data):
    value = 0xFFFF
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xA001 if value & 1 else 0)
    return value.to_bytes(2, "big")


def info_request(key):
    header = struct.pack(">IIHH", 1, 0, 0, 0)
    iv = secrets.token_bytes(16)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    data = enc.update(header + crc(header) + bytes(2)) + enc.finalize()
    return (bytes([0, 33, 0x30, 4]) + iv, bytes([1]) + data)


def parse_info(key, frame):
    if len(frame) < 81 or frame[0] != 4 or len(frame) % 16 != 1:
        raise ValueError("Unexpected device information framing")
    dec = Cipher(algorithms.AES(key), modes.CBC(frame[1:17])).decryptor()
    raw = dec.update(frame[17:]) + dec.finalize()
    _, reply_to, command, size = struct.unpack_from(">IIHH", raw)
    end = 12 + size
    if reply_to != 1 or command != 0 or size < 46 or end + 2 > len(raw):
        raise ValueError("Unexpected Bluetooth response")
    if crc(raw[:end]) != raw[end : end + 2]:
        raise ValueError("Invalid Bluetooth response checksum")
    return {
        "firmware": f"{raw[12]}.{raw[13]}",
        "protocol": f"{raw[14]}.{raw[15]}",
        "bound": bool(raw[17]),
    }


async def receive(queue):
    first = await queue.get()
    if len(first) < 4 or first[0]:
        raise ValueError("Invalid BLE fragment")
    size = first[1] & 127
    pos = 2
    if first[1] & 128:
        size |= first[2] << 7
        pos += 1
    if size > 2048 or first[pos] >> 4 != 3:
        raise ValueError("Invalid BLE v3 header")
    frame = first[pos + 1 :]
    index = 1
    while len(frame) < size:
        packet = await queue.get()
        if len(packet) < 2 or packet[0] != index:
            raise ValueError("Incomplete Bluetooth reply")
        frame += packet[1:]
        index += 1
    if len(frame) != size:
        raise ValueError("Invalid Bluetooth reply length")
    return frame


ADVERT = "0000a201-0000-1000-8000-00805f9b34fb"
SERVICE = "00001910-0000-1000-8000-00805f9b34fb"


async def device_info(client, service, local):
    """Read firmware information from a connected Bleak client."""
    if not local or len(local) != 16:
        raise ValueError("Missing device key")
    key = hashlib.md5(local[:6].encode()).digest()
    queue = asyncio.Queue()
    notify = service.get_characteristic("2b10")
    write = service.get_characteristic("2b11")
    if not notify or not write:
        raise ValueError("Tuya Bluetooth characteristics missing")
    await client.start_notify(notify, lambda _, data: queue.put_nowait(bytes(data)))
    async with asyncio.timeout(9):
        for packet in info_request(key):
            await client.write_gatt_char(write, packet, response=False)
        return parse_info(key, await receive(queue))

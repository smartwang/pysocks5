#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一个基于 Python 3.13 的 SOCKS5 代理实现（带鉴权 / 访问控制）

特性：
- SOCKS5 (RFC 1928)
- 用户名 / 密码认证 (RFC 1929)
- CONNECT 命令
- IPv4 / 域名 / IPv6
- asyncio 高并发
- IP 白名单控制

仅用于学习与内网环境，请勿直接暴露公网
"""

import asyncio
import os
import struct
import socket
from ipaddress import ip_address, ip_network

SOCKS_VERSION = 5

# ================= 配置区 =================
# 用户名密码（示例）
USERS = {
    "admin": "admin123",
    "dev": "devpass",
}

# 客户端 IP 白名单（空 = 不限制）
CLIENT_WHITELIST = [
    # ip_network("127.0.0.1/32"),
    # ip_network("192.168.0.0/16"),
]
# =========================================


def ip_allowed(ip: str) -> bool:
    if not CLIENT_WHITELIST:
        return True
    addr = ip_address(ip)
    return any(addr in net for net in CLIENT_WHITELIST)


async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while data := await reader.read(4096):
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()
        await writer.wait_closed()


async def handle_auth(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
    """RFC1929 用户名密码认证"""
    version = (await reader.readexactly(1))[0]
    if version != 0x01:
        return False

    ulen = (await reader.readexactly(1))[0]
    username = (await reader.readexactly(ulen)).decode()
    plen = (await reader.readexactly(1))[0]
    password = (await reader.readexactly(plen)).decode()

    if USERS.get(username) == password:
        writer.write(b"\x01\x00")  # success
        await writer.drain()
        return True
    else:
        writer.write(b"\x01\x01")  # failure
        await writer.drain()
        return False


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    client_ip = peer[0]

    if not ip_allowed(client_ip):
        writer.close()
        return

    try:
        # ===== 1. 握手 =====
        ver, nmethods = await reader.readexactly(2)
        methods = await reader.readexactly(nmethods)

        if ver != SOCKS_VERSION:
            writer.close()
            return

        # === 强制用户名密码认证 ===
        if 0x02 not in methods:
            # 客户端不支持用户名密码 → 拒绝
            writer.write(struct.pack("!BB", SOCKS_VERSION, 0xFF))
            await writer.drain()
            writer.close()
            return

        # 只选择 USERNAME/PASSWORD
        writer.write(struct.pack("!BB", SOCKS_VERSION, 0x02))
        await writer.drain()

        if not await handle_auth(reader, writer):
            writer.close()
            return

        # ===== 2. 请求 =====
        ver, cmd, _, atyp = await reader.readexactly(4)
        if cmd != 0x01:
            writer.close()
            return

        if atyp == 0x01:  # IPv4
            addr = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 0x03:
            l = (await reader.readexactly(1))[0]
            addr = (await reader.readexactly(l)).decode()
        elif atyp == 0x04:
            addr = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            writer.close()
            return

        port = struct.unpack("!H", await reader.readexactly(2))[0]

        # ===== 3. 连接目标 =====
        try:
            remote_reader, remote_writer = await asyncio.open_connection(addr, port)
        except Exception:
            writer.write(struct.pack("!BBBBIH", SOCKS_VERSION, 0x05, 0, 1, 0, 0))
            await writer.drain()
            writer.close()
            return

        # ===== 4. 成功响应 =====
        writer.write(struct.pack("!BBBBIH", SOCKS_VERSION, 0x00, 0, 1, 0, 0))
        await writer.drain()

        # ===== 5. 转发 =====
        await asyncio.gather(
            relay(reader, remote_writer),
            relay(remote_reader, writer),
        )

    except Exception:
        pass
    finally:
        if not writer.is_closing():
            writer.close()
            await writer.wait_closed()


async def main(host="0.0.0.0", port=1080):
    server = await asyncio.start_server(handle_client, host, port)
    print(f"SOCKS5 proxy with auth listening on {host}:{port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    server_port = int(os.getenv("SERVER_PORT", 1080))
    asyncio.run(main(port=server_port))
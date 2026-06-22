"""
wxSQLite3 AES-128-CBC 加解密核心
=================================
企业微信(WXWork)使用的数据库加密方案。

每页独立密钥：page_key = MD5(raw_key + pack("<I", page_no) + "sAlT")
每页独立IV：   IV = MD5( LCG(page_no + 1) )
第1页特殊处理：保留明文 fragment(bytes 16-23)，重组后解密
"""

import hashlib
import os
import sqlite3
import struct

from Crypto.Cipher import AES

PAGE_SZ = 4096
SQLITE_HDR = b"SQLite format 3\x00"
WXSQLITE3_SALT = b"sAlT"


def _modmult(a, b, c, m, s):
    """wxSQLite3 LCG 内部迭代"""
    q = s // a
    s = b * (s - a * q) - c * q
    if s < 0:
        s += m
    return s


def generate_initial_vector(page_no):
    """wxSQLite3 IV 派生：LCG + MD5"""
    z = page_no + 1
    initkey = bytearray(16)
    for idx in range(4):
        z = _modmult(52774, 40692, 3791, 2147483399, z)
        initkey[idx * 4: idx * 4 + 4] = struct.pack("<I", z & 0xFFFFFFFF)
    return hashlib.md5(initkey).digest()


def derive_page_key(raw_key, page_no):
    """wxSQLite3 页密钥派生：MD5(raw_key + page_no_le + "sAlT")"""
    if len(raw_key) != 16:
        raise ValueError("wxSQLite3 AES-128 raw key must be 16 bytes")
    material = raw_key + struct.pack("<I", page_no) + WXSQLITE3_SALT
    return hashlib.md5(material).digest()


def has_wxsqlite3_plain_header_fragment(page):
    """检查是否为 wxSQLite3 AES 模式的第1页（有明文 fragment）"""
    if len(page) < 24:
        return False
    header = page[16:24]
    page_size = (header[0] << 8) | header[1]
    if page_size == 1:
        page_size = 65536
    return (
        page_size >= 512
        and page_size <= 65536
        and (page_size & (page_size - 1)) == 0
        and header[5] == 0x40
        and header[6] == 0x20
        and header[7] == 0x20
    )


def is_wxsqlite3_aes128_page1(page):
    """判断是否为 wxSQLite3 AES-128 加密的第1页"""
    return page[: len(SQLITE_HDR)] != SQLITE_HDR and has_wxsqlite3_plain_header_fragment(page)


def decrypt_page(raw_key, page_data, page_no):
    """
    解密单个 wxSQLite3 AES-128-CBC 页面。
    page_no 从 1 开始。
    """
    if len(page_data) != PAGE_SZ:
        raise ValueError(f"page must be exactly {PAGE_SZ} bytes")

    page_key = derive_page_key(raw_key, page_no)
    iv = generate_initial_vector(page_no)

    data = bytearray(page_data)
    if page_no == 1 and has_wxsqlite3_plain_header_fragment(data):
        # 特殊 page 1 解密：
        #   bytes 16-23 是明文 fragment（含 page_size 等元信息）
        #   复制 bytes 8-15 到 16-23（跳过保留区）
        #   从 byte 16 开始 AES-CBC 解密
        #   丢弃解密后前 8 字节，恢复 fragment，补上 SQLite header
        db_header_fragment = bytes(data[16:24])
        data[16:24] = data[8:16]
        decrypted_tail = AES.new(page_key, AES.MODE_CBC, iv).decrypt(bytes(data[16:]))
        data[16:] = decrypted_tail
        if bytes(data[16:24]) != db_header_fragment:
            raise ValueError("wxSQLite3 AES-128 key validation failed")
        data[:16] = SQLITE_HDR
        return bytes(data)

    return AES.new(page_key, AES.MODE_CBC, iv).decrypt(bytes(data))


def verify_key(raw_key, page1):
    """快速验证密钥：解密第1页并检查 SQLite header"""
    if len(raw_key) != 16 or len(page1) < PAGE_SZ:
        return False
    try:
        decrypted = decrypt_page(raw_key, page1[:PAGE_SZ], 1)
        return decrypted[:16] == SQLITE_HDR
    except (ValueError, KeyError):
        return False


def decrypt_database(db_path, output_path, raw_key):
    """解密整个加密数据库。返回总页数。"""
    file_size = os.path.getsize(db_path)
    total_pages = (file_size + PAGE_SZ - 1) // PAGE_SZ

    with open(db_path, "rb") as fin, open(output_path, "wb") as fout:
        for page_idx in range(total_pages):
            page_data = fin.read(PAGE_SZ)
            if not page_data:
                break
            if len(page_data) < PAGE_SZ:
                page_data += b"\x00" * (PAGE_SZ - len(page_data))

            page_no = page_idx + 1
            fout.write(decrypt_page(raw_key, page_data, page_no))

    return total_pages


def verify_sqlite(path):
    """验证 SQLite 文件可读，返回表名列表"""
    conn = sqlite3.connect(path)
    try:
        return [row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()]
    finally:
        conn.close()

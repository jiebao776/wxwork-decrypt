"""
从 WXWork.exe 进程内存中提取 wxSQLite3 AES-128 原始密钥。

工作原理：
  企业微信在内存中以 cipher 结构体形式缓存数据库密钥：
    offset +0x00: flag0 (0x00)
    offset +0x04: flag4
    offset +0x08: raw_key (16 bytes)  ← 我们要的
    offset +0x2C: aes_ctx 指针
    offset +0x30: page_size 持有者

  本脚本扫描 WXWork.exe 的可读内存区域，搜索合法的 wxSQLite3 密钥，
  通过尝试解密 message.db 的第1页来验证候选密钥。

用法：
  python find_keys.py [--data-dir <path>] [--output <path>]
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import struct
import sys

# 将上级目录（wxwork_crypto.py 所在）加入路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wxwork_crypto import (
    PAGE_SZ,
    SQLITE_HDR,
    is_wxsqlite3_aes128_page1,
    verify_key,
)


# ── Windows 内存读取 ──────────────────────────────────────────

kernel32 = ctypes.windll.kernel32
MEM_COMMIT = 0x1000
READABLE_PROTECT = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wt.DWORD),
        ("_pad1", wt.DWORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
        ("_pad2", wt.DWORD),
    ]


def find_wxwork_pid():
    """通过进程名查找 WXWork.exe 的 PID"""
    import subprocess
    try:
        out = subprocess.check_output(
            ["tasklist", "/FI", "IMAGENAME eq WXWork.exe", "/FO", "CSV", "/NH"],
            text=True,
        )
        for line in out.strip().split("\n"):
            parts = line.replace('"', "").split(",")
            if len(parts) >= 2 and "WXWork.exe" in parts[0]:
                return int(parts[1].strip())
    except Exception:
        pass
    return None


def enum_regions(handle):
    """枚举进程的可读已提交内存区域"""
    regions = []
    addr = 0
    mbi = MBI()
    while addr < 0x7FFFFFFFFFFF:
        if kernel32.VirtualQueryEx(
            handle, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)
        ) == 0:
            break
        if (
            mbi.State == MEM_COMMIT
            and mbi.Protect in READABLE_PROTECT
            and 0 < mbi.RegionSize < 500 * 1024 * 1024
        ):
            regions.append((mbi.BaseAddress, mbi.RegionSize))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regions


def read_mem(handle, addr, size):
    """从进程内存读取数据"""
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(0)
    if kernel32.ReadProcessMemory(
        handle, ctypes.c_uint64(addr), buf, size, ctypes.byref(n)
    ):
        return buf.raw[: n.value]
    return None


# ── 密钥扫描 ──────────────────────────────────────────────────

def collect_db_files(data_dir):
    """收集 data_dir 下所有 .db 文件，并读取第1页用于验证"""
    db_files = []
    for root, _dirs, files in os.walk(data_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            path = os.path.join(root, name)
            size = os.path.getsize(path)
            if size < PAGE_SZ:
                continue
            with open(path, "rb") as f:
                page1 = f.read(PAGE_SZ)
            # 只收集 wxSQLite3 加密的文件
            if is_wxsqlite3_aes128_page1(page1):
                db_files.append((os.path.relpath(path, data_dir), path, page1))
    return db_files


def scan_memory(handle, db_files, regions):
    """
    扫描进程内存，寻找 16 字节候选密钥。
    对每个可读的 4 字节对齐位置，读取 16 字节作为候选 key，尝试解密。
    """
    candidates_tried = 0
    found_keys = {}  # db_path -> key_hex

    # 每 4 字节对齐采样（加速扫描）
    step = 4

    for idx, (base, size) in enumerate(regions):
        print(f"\r  扫描区域 {idx + 1}/{len(regions)} "
              f"(0x{base:016X}, {size / 1024 / 1024:.0f}MB)...", end="", flush=True)

        # 分批读取内存区域
        chunk_size = 256 * 1024  # 256KB batches
        for offset in range(0, size, chunk_size):
            actual_size = min(chunk_size + 16, size - offset)
            data = read_mem(handle, base + offset, actual_size)
            if not data:
                continue

            # 扫描每个对齐位置
            for i in range(0, len(data) - 16, step):
                candidate = data[i: i + 16]

                # 跳过全零、全 0xFF
                if candidate == b"\x00" * 16 or candidate == b"\xff" * 16:
                    continue

                # 用 message.db 的 page 1 验证（最快的验证方式）
                for rel, path, page1 in db_files:
                    if path in found_keys:
                        continue
                    if verify_key(candidate, page1):
                        key_hex = candidate.hex()
                        found_keys[path] = key_hex
                        addr = base + offset + i
                        print(f"\n  [FOUND] {rel}")
                        print(f"    key={key_hex}")
                        print(f"    地址: 0x{addr:016X}")
                        break

                candidates_tried += 1
                if candidates_tried % 500000 == 0:
                    print(f"\r  已尝试 {candidates_tried // 1000}K 候选...", end="", flush=True)

    print(f"\n  总计尝试 {candidates_tried} 个候选密钥")
    return found_keys


# ── 主入口 ────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="从 WXWork.exe 进程内存提取 wxSQLite3 数据库密钥"
    )
    parser.add_argument(
        "--data-dir",
        help="WXWork Data 目录路径。默认自动检测。",
    )
    parser.add_argument(
        "--output",
        help="结果输出文件（JSON）。默认打印到标准输出。",
    )
    args = parser.parse_args()

    # 1. 找到 WXWork 进程
    pid = find_wxwork_pid()
    if not pid:
        print("[!] 未找到 WXWork.exe 进程。请先启动企业微信。", file=sys.stderr)
        sys.exit(1)
    print(f"WXWork.exe PID: {pid}")

    # 2. 打开进程
    handle = kernel32.OpenProcess(
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
    )
    if not handle:
        print(f"[!] 无法打开进程 (PID={pid})。尝试以管理员权限运行。", file=sys.stderr)
        sys.exit(1)

    # 3. 收集需要解密的数据库
    if args.data_dir:
        data_dir = args.data_dir
    else:
        # 尝试自动检测
        import glob as _glob
        candidates = _glob.glob(
            os.path.expandvars(r"%USERPROFILE%\Documents\WXWork\*\Data")
        ) + _glob.glob(r"D:\WXWork_data\WXWork\*\Data")
        if not candidates:
            print("[!] 未找到 Data 目录。请用 --data-dir 指定。", file=sys.stderr)
            kernel32.CloseHandle(handle)
            sys.exit(1)
        data_dir = candidates[0]

    print(f"Data 目录: {data_dir}")
    db_files = collect_db_files(data_dir)
    if not db_files:
        print("[!] 未找到任何 wxSQLite3 加密的数据库。", file=sys.stderr)
        kernel32.CloseHandle(handle)
        sys.exit(1)
    print(f"找到 {len(db_files)} 个加密数据库")

    # 4. 枚举内存区域
    regions = enum_regions(handle)
    print(f"可读内存区域: {len(regions)}")

    # 5. 扫描密钥
    found = scan_memory(handle, db_files, regions)
    kernel32.CloseHandle(handle)

    # 6. 输出结果
    if not found:
        print("\n[!] 未找到有效密钥。", file=sys.stderr)
        sys.exit(1)

    print(f"\n找到 {len(found)} 个密钥:")
    for db_path, key_hex in found.items():
        print(f"  {db_path}")
        print(f"  key = {key_hex}")

    if args.output:
        import json
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"_data_dir": data_dir, "keys": found}, f, indent=2, ensure_ascii=False)
        print(f"\n已保存到: {args.output}")


if __name__ == "__main__":
    main()

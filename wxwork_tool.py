#!/usr/bin/env python3
"""
企业微信(WXWork)聊天记录解密与导出工具
========================================

一站式工具：解密 wxSQLite3 AES-128-CBC 加密的数据库 → 导出消息为可读文本。

加密方案：wxSQLite3 AES-128-CBC 页面级加密
  - 每页独立密钥：page_key = MD5(raw_key + pack("<I", page_no) + "sAlT")
  - 每页独立IV：LCG随机数生成 + MD5
  - 第1页特殊处理：保留明文 fragment(bytes 16-23)，重组后解密

用法：
  python wxwork_tool.py full-pipeline --key <hex_key> --data-dir <path> [--output-dir <path>]
  python wxwork_tool.py decrypt-db    --key <hex_key> --db <path> --out <path>
  python wxwork_tool.py decrypt-all   --key <hex_key> --data-dir <path>
  python wxwork_tool.py export        --msg-db <path> [--user-db <path>] [--output-dir <path>]

依赖：pip install pycryptodome

注意：.bak 备份文件使用不同的流加密方案（非wxSQLite3），本工具不支持解密 bak 文件。
"""

import argparse
import hashlib
import os
import shutil
import sqlite3
import struct
import sys
from datetime import datetime

# ============================================================
#  wxSQLite3 AES-128-CBC 加解密核心
# ============================================================

PAGE_SZ = 4096
SALT = b"sAlT"
SQLITE_HDR = b"SQLite format 3\x00"


def _modmult(a, b, c, m, s):
    """wxSQLite3 LCG 内部迭代"""
    q = s // a
    s = b * (s - a * q) - c * q
    if s < 0:
        s += m
    return s


def generate_iv(page_no):
    """wxSQLite3 IV 派生：LCG + MD5"""
    z = page_no + 1
    initkey = bytearray(16)
    for idx in range(4):
        z = _modmult(52774, 40692, 3791, 2147483399, z)
        initkey[idx * 4: idx * 4 + 4] = struct.pack("<I", z & 0xFFFFFFFF)
    return hashlib.md5(initkey).digest()


def derive_page_key(raw_key, page_no):
    """wxSQLite3 页密钥派生"""
    if isinstance(raw_key, str):
        raw_key = bytes.fromhex(raw_key)
    material = raw_key + struct.pack("<I", page_no) + SALT
    return hashlib.md5(material).digest()


def decrypt_page(raw_key, page_data, page_no):
    """
    解密单个 wxSQLite3 AES-128-CBC 页面。
    page_no 从 1 开始（对应原始数据库的第 0 个 page index）。
    返回解密后的 4096 字节 page。
    """
    from Crypto.Cipher import AES

    page_key = derive_page_key(raw_key, page_no)
    iv = generate_iv(page_no)
    cipher = AES.new(page_key, AES.MODE_CBC, iv)

    if page_no == 1:
        # wxSQLite3 特殊页面1解密：
        #   bytes 16-23 是明文 fragment（保存原始 page size 等信息）
        #   将 bytes 8-15 复制到 16-23，然后从 byte 16 开始 AES-CBC 解密
        #   解密后丢弃前 8 字节（被复制的保留区），恢复 fragment
        fragment = bytes(page_data[16:24])
        modified = bytearray(page_data)
        modified[16:24] = page_data[8:16]
        decrypted_tail = cipher.decrypt(bytes(modified[16:]))
        page_out = bytearray(PAGE_SZ)
        page_out[:16] = SQLITE_HDR
        page_out[16:24] = fragment
        page_out[24:] = decrypted_tail[8:]
        return bytes(page_out)
    else:
        return cipher.decrypt(bytes(page_data))


def decrypt_database(db_path, output_path, raw_key):
    """
    解密整个 wxSQLite3 加密数据库。
    raw_key: 16 字节 hex 字符串或 bytes。
    """
    if isinstance(raw_key, str):
        raw_key = bytes.fromhex(raw_key)

    file_size = os.path.getsize(db_path)
    total_pages = (file_size + PAGE_SZ - 1) // PAGE_SZ

    with open(db_path, "rb") as fin, open(output_path, "wb") as fout:
        for page_idx in range(total_pages):
            page_data = fin.read(PAGE_SZ)
            if not page_data:
                break
            if len(page_data) < PAGE_SZ:
                page_data = page_data + b"\x00" * (PAGE_SZ - len(page_data))

            page_no = page_idx + 1  # 1-based
            decrypted = decrypt_page(raw_key, page_data, page_no)
            fout.write(decrypted)

    return total_pages


def verify_key(raw_key, db_path):
    """快速验证密钥：解密第1页并检查 SQLite header。"""
    if isinstance(raw_key, str):
        raw_key = bytes.fromhex(raw_key)

    with open(db_path, "rb") as f:
        pg1 = f.read(PAGE_SZ)

    try:
        decrypted = decrypt_page(raw_key, pg1, 1)
        return decrypted[:16] == SQLITE_HDR
    except Exception:
        return False


# ============================================================
#  Protobuf 消息内容解析
# ============================================================

def extract_text(content):
    """从 WXWork protobuf 消息内容中递归提取可读文本。"""
    if not content:
        return ""

    def parse_varint(data, offset):
        val = 0
        for i in range(min(9, len(data) - offset)):
            b = data[offset + i]
            val = (val << 7) | (b & 0x7F)
            if not (b & 0x80):
                return val, i + 1
        return val, 9

    def parse_protobuf(data):
        fields = []
        off = 0
        while off < len(data):
            if off >= len(data):
                break
            tag, n = parse_varint(data, off)
            off += n
            field_num = tag >> 3
            wire_type = tag & 0x07

            if wire_type == 0:  # varint
                val, n = parse_varint(data, off)
                off += n
                fields.append((field_num, wire_type, val))
            elif wire_type == 2:  # length-delimited
                length, n = parse_varint(data, off)
                off += n
                if off + length <= len(data):
                    sub_data = data[off:off + length]
                    off += length
                    try:
                        text = sub_data.decode("utf-8")
                        if all(
                            c.isprintable() or "\u4e00" <= c <= "\u9fff"
                            or "\u3000" <= c <= "\u303f" or c in "\n\r\t "
                            for c in text
                        ):
                            fields.append((field_num, wire_type, text))
                        else:
                            fields.append((field_num, wire_type, parse_protobuf(sub_data)))
                    except Exception:
                        fields.append((field_num, wire_type, parse_protobuf(sub_data)))
                else:
                    break
            elif wire_type == 5:  # 32-bit
                off += 4
            else:
                break
        return fields

    def collect_text(fields):
        texts = []
        for _fn, wt, val in fields:
            if wt == 2:
                if isinstance(val, str):
                    texts.append(val)
                elif isinstance(val, list):
                    texts.extend(collect_text(val))
        return texts

    return "".join(collect_text(parse_protobuf(content)))


# ============================================================
#  消息导出
# ============================================================

MESSAGE_TYPES = {
    1: "[Image]", 2: None, 3: "[File]", 4: "[Voice]",
    5: "[Video]", 13: "[Sticker]", 14: "[Location]",
    15: "[Card]", 21: "[Mixed]", 23: "[Forward]", 26: "[Voip]",
}


def export_messages(msg_db_path, output_dir, user_db_path=None):
    """
    从解密后的 message.db 导出消息为 UTF-8 文本文件。
    返回导出的对话数量。
    """
    os.makedirs(output_dir, exist_ok=True)

    # 加载用户名映射
    users = {}
    if user_db_path and os.path.exists(user_db_path):
        conn = sqlite3.connect(user_db_path)
        for uid, name, ename in conn.execute(
            "SELECT id, name, english_name FROM user_table"
        ):
            users[uid] = name or ename or str(uid)
        conn.close()

    msg_conn = sqlite3.connect(msg_db_path)

    conversations = msg_conn.execute("""
        SELECT conversation_id, COUNT(*) as cnt,
               MIN(send_time) as first, MAX(send_time) as last
        FROM message_table
        GROUP BY conversation_id
        ORDER BY cnt DESC
    """).fetchall()

    exported = 0
    total_msgs = 0

    for conv_id, count, first_ts, last_ts in conversations:
        if count < 5:
            continue

        safe_name = conv_id.replace(":", "_").replace("/", "_")[:60]
        fpath = os.path.join(output_dir, f"{safe_name}.txt")

        first_dt = datetime.fromtimestamp(first_ts).strftime("%Y-%m-%d %H:%M")
        last_dt = datetime.fromtimestamp(last_ts).strftime("%Y-%m-%d %H:%M")

        with open(fpath, "w", encoding="utf-8") as f:
            f.write(f"Conversation: {conv_id}\n")
            f.write(f"Messages: {count}\n")
            f.write(f"Period: {first_dt} ~ {last_dt}\n")
            f.write("=" * 60 + "\n\n")

            offset = 0
            batch_size = 5000
            msg_count = 0

            while True:
                batch = msg_conn.execute(
                    """SELECT message_id, sender_id, content_type, send_time, content
                       FROM message_table
                       WHERE conversation_id = ?
                       ORDER BY send_time ASC
                       LIMIT ? OFFSET ?""",
                    (conv_id, batch_size, offset),
                ).fetchall()

                if not batch:
                    break

                for mid, sid, ct, st, content in batch:
                    ts = datetime.fromtimestamp(st).strftime("%Y-%m-%d %H:%M:%S")
                    sender = users.get(sid, str(sid))

                    text = MESSAGE_TYPES.get(ct)
                    if text is None and content:
                        text = extract_text(content)
                    if not text:
                        text = f"[type={ct}]"

                    if text.strip():
                        f.write(f"[{ts}] {sender}({sid}): {text}\n")
                        msg_count += 1

                offset += batch_size

        exported += 1
        total_msgs += msg_count

    msg_conn.close()
    return exported, total_msgs


# ============================================================
#  命令入口
# ============================================================

def cmd_decrypt_db(args):
    """解密单个数据库"""
    if not args.key:
        print("错误：需要 --key 参数（16字节hex字符串）", file=sys.stderr)
        sys.exit(1)
    if not args.db or not args.out:
        print("错误：需要 --db 和 --out 参数", file=sys.stderr)
        sys.exit(1)

    print(f"解密: {args.db}")
    raw_key = bytes.fromhex(args.key)

    if not verify_key(raw_key, args.db):
        print("警告：密钥验证失败，解密后的 SQLite header 不匹配", file=sys.stderr)
        if not args.force:
            print("使用 --force 强制继续，或检查密钥是否正确", file=sys.stderr)
            sys.exit(1)

    pages = decrypt_database(args.db, args.out, raw_key)
    print(f"完成: {pages} 页 -> {args.out}")

    # 验证
    try:
        conn = sqlite3.connect(args.out)
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        print(f"验证通过: {len(tables)} 个表")
        conn.close()
    except Exception as e:
        print(f"验证失败: {e}", file=sys.stderr)


def cmd_decrypt_all(args):
    """批量解密目录下所有数据库"""
    if not args.key:
        print("错误：需要 --key 参数", file=sys.stderr)
        sys.exit(1)

    raw_key = bytes.fromhex(args.key)
    output_dir = args.output_dir or os.path.join(os.path.dirname(__file__), "decrypted_dbs")
    os.makedirs(output_dir, exist_ok=True)

    success, skipped, failed = 0, 0, 0
    for fname in sorted(os.listdir(args.data_dir)):
        if not fname.endswith(".db"):
            continue
        fpath = os.path.join(args.data_dir, fname)
        if os.path.getsize(fpath) < PAGE_SZ:
            continue

        if not verify_key(raw_key, fpath):
            print(f"  跳过 {fname} (密钥不匹配)")
            skipped += 1
            continue

        out_path = os.path.join(output_dir, fname)
        try:
            pages = decrypt_database(fpath, out_path, raw_key)
            print(f"  OK {fname} ({pages}页)")
            success += 1
        except Exception as e:
            print(f"  失败 {fname}: {e}")
            failed += 1

    print(f"\n结果: {success} 成功, {skipped} 跳过(密钥不同), {failed} 失败")


def cmd_export(args):
    """导出消息为文本文件"""
    output_dir = args.output_dir or os.path.join(os.path.dirname(__file__), "exported_chats")
    n, total = export_messages(args.msg_db, output_dir, args.user_db)
    print(f"导出完成: {n} 个对话, {total} 条消息 -> {output_dir}")


def cmd_full_pipeline(args):
    """完整流程：解密全部 + 导出消息"""
    if not args.key:
        print("错误：需要 --key 参数", file=sys.stderr)
        sys.exit(1)

    base = args.output_dir or os.path.join(os.path.dirname(__file__), "output")
    decrypted_dir = os.path.join(base, "decrypted_dbs")
    export_dir = os.path.join(base, "exported_chats")

    # Step 1: 解密
    print("=" * 50)
    print("Step 1: 批量解密数据库")
    print("=" * 50)
    raw_key = bytes.fromhex(args.key)

    os.makedirs(decrypted_dir, exist_ok=True)
    for fname in sorted(os.listdir(args.data_dir)):
        if not fname.endswith(".db"):
            continue
        fpath = os.path.join(args.data_dir, fname)
        if os.path.getsize(fpath) < PAGE_SZ:
            continue

        if not verify_key(raw_key, fpath):
            print(f"  跳过 {fname} (密钥不匹配)")
            continue

        out_path = os.path.join(decrypted_dir, fname)
        try:
            pages = decrypt_database(fpath, out_path, raw_key)
            print(f"  OK {fname} ({pages}页)")
        except Exception as e:
            print(f"  失败 {fname}: {e}")

    # Step 2: 导出
    print("\n" + "=" * 50)
    print("Step 2: 导出消息")
    print("=" * 50)
    msg_db = os.path.join(decrypted_dir, "message.db")
    user_db = os.path.join(decrypted_dir, "user.db")

    if not os.path.exists(msg_db):
        print(f"错误: message.db 未找到于 {msg_db}", file=sys.stderr)
        sys.exit(1)

    n, total = export_messages(msg_db, export_dir, user_db)
    print(f"导出完成: {n} 个对话, {total} 条消息 -> {export_dir}")

    # Step 3: 摘要
    print("\n" + "=" * 50)
    print("Step 3: 生成摘要")
    print("=" * 50)
    _print_summary(export_dir, msg_db)


def _print_summary(export_dir, msg_db_path):
    """打印导出数据的基本统计摘要。"""
    txt_files = [f for f in os.listdir(export_dir) if f.endswith(".txt")]
    total_lines = 0
    for fname in txt_files:
        with open(os.path.join(export_dir, fname), "r", encoding="utf-8") as f:
            total_lines += sum(1 for _ in f)

    conn = sqlite3.connect(msg_db_path)
    total_msgs = conn.execute("SELECT COUNT(*) FROM message_table").fetchone()[0]
    senders = conn.execute("SELECT COUNT(DISTINCT sender_id) FROM message_table").fetchone()[0]
    convs = conn.execute("SELECT COUNT(DISTINCT conversation_id) FROM message_table").fetchone()[0]
    conn.close()

    print(f"  数据库消息总数: {total_msgs}")
    print(f"  不同发送者: {senders}")
    print(f"  不同对话: {convs}")
    print(f"  导出文本文件: {len(txt_files)}")
    print(f"  导出行数: {total_lines}")


# ============================================================
#  CLI
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="企业微信聊天记录解密与导出工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 完整流程：解密全部数据库 + 导出消息
  python wxwork_tool.py full-pipeline --key abc123... --data-dir "D:/WXWork/Data"

  # 仅解密单个数据库
  python wxwork_tool.py decrypt-db --key abc123... --db message.db --out decrypted.db

  # 批量解密
  python wxwork_tool.py decrypt-all --key abc123... --data-dir "D:/WXWork/Data" --output-dir ./decrypted

  # 从已解密的数据库导出消息
  python wxwork_tool.py export --msg-db ./decrypted/message.db --user-db ./decrypted/user.db
        """,
    )
    sub = parser.add_subparsers(dest="command", help="子命令")

    # --- decrypt-db ---
    p = sub.add_parser("decrypt-db", help="解密单个数据库")
    p.add_argument("--key", required=True, help="16字节原始密钥(hex字符串)")
    p.add_argument("--db", required=True, help="加密数据库路径")
    p.add_argument("--out", required=True, help="解密输出路径")
    p.add_argument("--force", action="store_true", help="跳过密钥验证强制解密")

    # --- decrypt-all ---
    p = sub.add_parser("decrypt-all", help="批量解密目录下所有匹配的数据库")
    p.add_argument("--key", required=True, help="16字节原始密钥(hex字符串)")
    p.add_argument("--data-dir", required=True, help="WXWork Data 目录路径")
    p.add_argument("--output-dir", help="解密输出目录（默认: ./decrypted_dbs）")

    # --- export ---
    p = sub.add_parser("export", help="从解密后的数据库导出消息文本")
    p.add_argument("--msg-db", required=True, help="解密后的 message.db 路径")
    p.add_argument("--user-db", help="解密后的 user.db 路径（用于用户名映射）")
    p.add_argument("--output-dir", help="导出目录（默认: ./exported_chats）")

    # --- full-pipeline ---
    p = sub.add_parser("full-pipeline", help="一键执行：解密全部 + 导出消息")
    p.add_argument("--key", required=True, help="16字节原始密钥(hex字符串)")
    p.add_argument("--data-dir", required=True, help="WXWork Data 目录路径")
    p.add_argument("--output-dir", help="总输出目录（默认: ./output）")

    args = parser.parse_args()

    if args.command == "decrypt-db":
        cmd_decrypt_db(args)
    elif args.command == "decrypt-all":
        cmd_decrypt_all(args)
    elif args.command == "export":
        cmd_export(args)
    elif args.command == "full-pipeline":
        cmd_full_pipeline(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

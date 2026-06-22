# WXWork Decrypt

企业微信(WeChat Work)聊天记录解密与导出工具。

## 加密原理

企业微信使用 **wxSQLite3 AES-128-CBC** 页面级加密（非 SQLCipher）：

```
page_key = MD5(raw_key || pack("<I", page_no) || "sAlT")
IV       = MD5(LCG(page_no + 1))
```

- 每 4096 字节为一页，page_no 从 1 开始
- 每页独立密钥和 IV
- 第 1 页特殊处理：bytes 16-23 保留明文 fragment，需重组后解密

## 安装

```bash
pip install -r requirements.txt
```

## 用法

### 一键流程

```bash
python wxwork_tool.py full-pipeline \
  --key <16字节hex密钥> \
  --data-dir "D:\WXWork_data\WXWork\<账号ID>\Data"
```

解密全部数据库 → 导出消息文本 → 打印摘要。

### 没有密钥？先提取

```bash
# 启动企业微信后运行
python find_keys.py --data-dir "D:\WXWork_data\WXWork\<账号ID>\Data"
```

### 分步操作

```bash
# 解密单个数据库
python wxwork_tool.py decrypt-db --key <hex> --db message.db --out decrypted.db

# 批量解密
python wxwork_tool.py decrypt-all --key <hex> --data-dir <path>

# 导出消息（从已解密的 DB）
python wxwork_tool.py export --msg-db decrypted/message.db --user-db decrypted/user.db
```

## 输出格式

```
[2024-06-15 14:32:01] 张三(1688857223614750): 今天需求上线了吗
[2024-06-15 14:32:05] 李昊杰(1688857223614750): 上了 okk
```

## 文件说明

| 文件 | 用途 |
|------|------|
| `wxwork_tool.py` | 主工具：解密 + 导出 + 分析 |
| `wxwork_crypto.py` | wxSQLite3 加解密核心算法 |
| `find_keys.py` | 从 WXWork.exe 进程内存提取密钥 |
| `requirements.txt` | Python 依赖 |

## 限制

- 仅支持 wxSQLite3 AES-128-CBC 加密（企业微信 ≥4.x）
- **不支持** .bak 备份文件（使用不同的流加密方案）
- 部分数据库（avatar_store_v3.db, cloud_disk.db）可能使用不同密钥
- `find_keys.py` 仅支持 Windows，需管理员权限

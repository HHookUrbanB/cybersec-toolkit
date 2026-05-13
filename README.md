# 🔐 Cybersec Toolkit | 网络安全工具集合

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/)

> 一个集合了各类网络安全工具的开源项目，涵盖信息收集、Web安全、网络攻击与防御等领域。

---

## 📁 项目结构

```
cybersec-toolkit/
├── info-gathering/     # 🔍 信息收集
│   ├── subdomain/      # 子域名枚举
│   ├── port-scan/      # 端口扫描
│   └── fingerprint/    # 指纹识别
├── web-security/       # 🌐 Web安全
│   ├── sqli/           # SQL注入
│   ├── xss/            # XSS跨站脚本
│   └── scanner/        # 漏洞扫描
├── network/            # 📡 网络安全
│   ├── sniffing/       # 流量嗅探
│   └── spoofing/       # 欺骗攻击
├── password/           # 🔑 密码安全
│   ├── hash-crack/     # 哈希破解
│   └── brute-force/    # 暴力破解
├── exploitation/       # 💥 漏洞利用
│   ├── payloads/       # Payload生成
│   └── post-exploit/   # 后渗透
├── defense/            # 🛡️ 防御工具
│   ├── log-analysis/   # 日志分析
│   └── ids/            # 入侵检测
├── utils/              # 🛠️ 通用工具
└── scripts/            # 📜 自动化脚本
```

---

## 🚀 快速开始

### 克隆项目
```bash
git clone https://github.com/HHookUrbanB/cybersec-toolkit.git
cd cybersec-toolkit
```

### 安装依赖
```bash
pip install -r requirements.txt
```

---

## 🛠️ 工具列表

### 🔍 信息收集 (info-gathering)

| 工具 | 描述 | 语言 |
|------|------|------|
| [subdomain-enum](info-gathering/subdomain/) | 子域名枚举工具 | Python |
| [port-scanner](info-gathering/port-scan/) | 多线程端口扫描器 | Python |
| [web-finger](info-gathering/fingerprint/) | Web指纹识别 | Python |

### 🌐 Web安全 (web-security)

| 工具 | 描述 | 语言 |
|------|------|------|
| [sqli-scanner](web-security/sqli/) | SQL注入检测 | Python |
| [xss-hunter](web-security/xss/) | XSS漏洞检测 | Python |
| [vuln-scanner](web-security/scanner/) | 综合漏洞扫描 | Python |

### 📡 网络安全 (network)

| 工具 | 描述 | 语言 |
|------|------|------|
| [packet-sniffer](network/sniffing/) | 网络嗅探器 | Python |
| [arp-spoofer](network/spoofing/) | ARP欺骗工具 | Python |

### 🔑 密码安全 (password)

| 工具 | 描述 | 语言 |
|------|------|------|
| [hash-cracker](password/hash-crack/) | 多算法哈希破解 | Python |
| [brute-forcer](password/brute-force/) | 通用暴力破解框架 | Python |

### 💥 漏洞利用 (exploitation)

| 工具 | 描述 | 语言 |
|------|------|------|
| [payload-gen](exploitation/payloads/) | Payload生成器 | Python |
| [post-exploit](exploitation/post-exploit/) | 后渗透工具集 | Python |

### 🛡️ 防御工具 (defense)

| 工具 | 描述 | 语言 |
|------|------|------|
| [log-analyzer](defense/log-analysis/) | 日志分析工具 | Python |
| [ids-lite](defense/ids/) | 轻量级入侵检测 | Python |

---

## 📖 使用说明

每个工具目录下都有独立的 README.md 和使用说明，请进入对应目录查看。

### 示例：端口扫描
```bash
cd info-gathering/port-scan
python scanner.py -t 192.168.1.1 -p 1-1000
```

### 示例：子域名枚举
```bash
cd info-gathering/subdomain
python enum.py -d example.com
```

---

## ⚠️ 免责声明

**本项目仅供安全研究和授权测试使用。**

使用者应遵守当地法律法规，未经授权对他人系统进行测试属于违法行为。本项目作者不对任何滥用行为承担责任。

---

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！

1. Fork 本项目
2. 创建你的分支 (`git checkout -b feature/awesome-tool`)
3. 提交更改 (`git commit -m 'Add awesome tool'`)
4. 推送到分支 (`git push origin feature/awesome-tool`)
5. 创建 Pull Request

---

## 📜 License

MIT License - 详见 [LICENSE](LICENSE)

---

## 👤 Author

**Henry** - [GitHub](https://github.com/HHookUrbanB)

---

## ⭐ Star History

如果觉得有用，请给个 Star ⭐ 支持一下！

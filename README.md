# AI-Auth-Local

本地加密存储 AI 服务 API Keys 的 CLI 工具。

## 功能

- 🔐 **本地加密存储** - AES-GCM + PBKDF2 加密
- 🔑 **API Key 管理** - 添加、列出、获取、删除
- 📤 **环境变量注入** - 一键 export 到当前 shell

## 安装

```bash
# 克隆
git clone https://github.com/ZSeven-W/ai-auth-local.git
cd ai-auth-local

# 构建
go build -o auth ./cmd/auth

# 安装到 PATH
sudo cp auth /usr/local/bin/
```

## 使用

```bash
# 添加 API key (首次会创建金库)
auth add openai sk-xxx

# 列出所有 key
auth list

# 获取 key 值
auth get openai

# 删除 key
auth remove openai

# 输出 export 命令
eval "$(auth env openai)"

# 静默模式 (非交互终端)
auth --password "your-vault-password" add openai sk-xxx
```

## 安全

- 密码派生: PBKDF2 (600,000 iterations, SHA-256)
- 加密: AES-256-GCM
- 存储位置: `~/.ai-auth-local/vault.json`

## License

MIT

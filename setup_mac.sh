#!/bin/zsh
# 一键完成 macOS cloudflared 安装、Tunnel 创建、DNS 绑定及配置写入
# 用法：./setup_mac.sh <你的子域名> [tunnel名称，默认 mac-mcp]

set -euo pipefail

HOSTNAME="${1:-}"
TUNNEL_NAME="${2:-mac-mcp}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCHEME="https"
LOCAL_SCHEME="http"

if [ -z "$HOSTNAME" ]; then
  echo "用法: ./setup_mac.sh <你的子域名> [tunnel名称]"
  exit 1
fi

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

if [ ! -f "$SCRIPT_DIR/.env" ] && [ -f "$SCRIPT_DIR/.env.example" ]; then
  cp "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
  chmod 600 "$SCRIPT_DIR/.env"
fi

if ! command -v cloudflared >/dev/null 2>&1; then
  echo "📦 正在安装 cloudflared..."
  if command -v brew >/dev/null 2>&1; then
    brew install cloudflared
  else
    echo "❌ 未检测到 cloudflared 或 Homebrew，请先安装 cloudflared 后重试。" >&2
    exit 1
  fi
fi

if [ ! -f "$HOME/.cloudflared/cert.pem" ]; then
  echo "🔐 正在打开浏览器登录 Cloudflare，请选中你的域名并点授权..."
  cloudflared tunnel login
fi

get_tunnel_uuid() {
  cloudflared tunnel list -o json | python3 -c '
import json, sys
name = sys.argv[1]
items = json.load(sys.stdin) or []
for it in items:
    if it.get("name") == name and not it.get("deleted_at"):
        print(it.get("id", ""))
        break
' "$1"
}

echo "🚇 正在创建或查找 Tunnel: $TUNNEL_NAME ..."
TUNNEL_UUID="$(get_tunnel_uuid "$TUNNEL_NAME")"

if [ -z "$TUNNEL_UUID" ]; then
  cloudflared tunnel create "$TUNNEL_NAME"
  TUNNEL_UUID="$(get_tunnel_uuid "$TUNNEL_NAME")"
fi

if [ -z "$TUNNEL_UUID" ]; then
  echo "❌ 未能获取 Tunnel UUID，请检查 cloudflared 输出。" >&2
  exit 1
fi

echo "🌐 正在绑定 DNS: $HOSTNAME -> $TUNNEL_NAME ($TUNNEL_UUID)..."
cloudflared tunnel route dns -f "$TUNNEL_NAME" "$HOSTNAME"

PORT_VAL="$(python3 - "$SCRIPT_DIR/.env" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
port = "18765"
if p.is_file():
    for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if line.startswith("PORT="):
            val = line.split("=", 1)[1].strip().strip("\"'")
            if val.isdigit():
                port = val
                break
print(port)
PY
)"

CRED_FILE="$HOME/.cloudflared/${TUNNEL_UUID}.json"
PUB_URL="${SCHEME}://${HOSTNAME}"
LOCAL_SVC="${LOCAL_SCHEME}://localhost:${PORT_VAL}"

python3 - "$SCRIPT_DIR/cloudflared.yml" "$TUNNEL_UUID" "$CRED_FILE" "$HOSTNAME" "$LOCAL_SVC" <<'PY'
import json, sys
from pathlib import Path

yml_path, uuid_s, cred_s, host_s, svc_s = sys.argv[1:6]
content = (
    f"tunnel: {json.dumps(uuid_s)}\n"
    f"credentials-file: {json.dumps(cred_s)}\n\n"
    "ingress:\n"
    f"  - hostname: {json.dumps(host_s)}\n"
    f"    service: {json.dumps(svc_s)}\n"
    "  - service: http_status:404\n"
)
p = Path(yml_path)
p.write_text(content, encoding="utf-8")
p.chmod(0o600)
PY

python3 - "$SCRIPT_DIR/.env" "$PUB_URL" <<'PY'
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
pub_url = sys.argv[2]
lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.is_file() else []
out = []
replaced = False
for line in lines:
    if line.startswith("PUBLIC_BASE_URL="):
        out.append(f"PUBLIC_BASE_URL={pub_url}")
        replaced = True
    else:
        out.append(line)
if not replaced:
    out.append(f"PUBLIC_BASE_URL={pub_url}")
env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
env_path.chmod(0o600)
PY

chmod +x "$SCRIPT_DIR/run.sh" 2>/dev/null || true

echo ""
echo "✅ 全部配置完成！"
echo "1. 首次配对启动 MCP：   cd $SCRIPT_DIR && ./run.sh --pair   (记下终端打印的一次性配对码 PIN)"
echo "2. 新开终端启动隧道：   cd $SCRIPT_DIR && cloudflared tunnel --config cloudflared.yml run"
echo "3. 客户端填写 URL：     ${PUB_URL}/mcp  (跳转授权页后输入终端打印的一次性配对码)"
echo "4. 日常锁定模式启动：   cd $SCRIPT_DIR && ./run.sh"

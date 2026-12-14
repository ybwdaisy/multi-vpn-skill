# Multi VPN Skill

在 macOS 上同时使用多家公司 VPN。用 `vpn` 查看服务、网卡和路由，配合 Clash Verge / Rev 让不同公司的域名走各自的隧道。

## 安装

需要 Node.js 18+、npm 和已经配置好的 VPN 客户端。让 AI 助手安装时，可以直接发送这段话。

> 请从 https://github.com/ybwdaisy/multi-vpn-skill 安装 skills/multi-vpn，读取 SKILL.md，先检查现有 VPN 和 Clash。迁移已有内网规则时，用我提供的真实内网地址验证。保留订阅、节点和其他 VPN 连接。

也可手动执行以下命令。保留安装目录，后台会从这里加载脚本。

```sh
git clone https://github.com/ybwdaisy/multi-vpn-skill.git
cd multi-vpn-skill/skills/multi-vpn
npm ci --ignore-scripts --no-audit --no-fund
node scripts/vpn.cjs setup
export PATH="$HOME/.local/bin:$PATH"
```

已有 Clash 内网规则时，先安装支持 Multi VPN 的 [Clash Smart Routing](https://github.com/ybwdaisy/clash-smart-routing-skill) 版本，连接旧 VPN，把最后的 setup 换成 `node scripts/vpn.cjs setup --verify https://portal.corp.example`。换成真实可用的内网地址。命令会备份旧配置，预检系统访问，再核对 Clash 的规则和 HTTP 响应。失败时恢复安装前的文件。

## 一家公司配一次

```sh
vpn add .corp.example --via openvpn
vpn add .office.example --via ruijie
vpn list
vpn status
vpn doctor http://git.office.example
```

`.corp.example` 匹配所有层级的子域，根域沿用原策略。`corp.example` 同时包含根域。嵌套后缀中，更具体的优先。重复改绑先用 `vpn remove .corp.example`。

- 已知内网服务时，可用 `vpn add .corp.example --probe git.corp.example`。所有解析结果都指向同一个已识别的 VPN 才会自动绑定。
- `--via` 可选 `openvpn`、`ruijie`、`tailscale`。连接、登录、断开均在各客户端操作。
- 有专用 DNS 时，使用 `vpn add .corp.example --via openvpn --dns 10.0.0.53`。先确认 DNS 服务器的系统路由。仅排除 Fake-IP 可用 `vpn add .internal.example --dns-only`。
- `vpn status --json` 显示系统接口、IPv4 重叠路由、规则与代理状态。`vpn doctor` 对比系统及显式代理的 HTTP 响应，路由不符时跳过相应请求。HTTP 200 仍需核对浏览器是否到达预期页面。

## 工作方式与限制

独立使用时，macOS 和 VPN 客户端负责实际路由。工具读取系统服务和路由，诊断前缀冲突。网关没有下发目标网段时需先解决客户端接入问题。

与兼容版 Clash Verge / Rev 集成后，后台通过系统网络事件和 15 秒兜底检查更新私有的 `~/.config/multi-vpn/routes.json`。Clash Skill 负责应用规则并排除 Fake-IP。断开、接口不明确或心跳超过 45 秒时，下一次成功同步会拒绝相应的 Clash 请求。已有系统代理绕过项、NO_PROXY、已有连接和绕过 Clash 的应用仍受系统路由控制。Tailscale 与 Verge 共用时建议开启系统代理。

当前以 macOS NetworkExtension 服务标识识别接口。OpenVPN Connect 和 Tailscale 已实机识别。锐捷适配覆盖已知服务标识，首次部署请用 `vpn status` 和真实 Git 站点核验。多个同类 VPN 或同名重叠网段需要核对实际路由。

## 更新与卸载

在安装目录更新代码并运行 `npm ci --ignore-scripts`、`node scripts/vpn.cjs setup`。原有的 `proxy intranet list/add/remove` 和 `proxy doctor <域名>` 可继续使用。旧的精确绕过、JSON 诊断由 Clash Skill 提供。

`vpn uninstall` 移除托管命令、后台和规则快照，保留本地设置及备份。旧版 Clash 内网配置将在下一轮同步时重新生效。备份和本机配置仅留在用户目录。

从仓库根目录运行 `node --test tests/*.test.cjs`。测试使用模拟服务和域名。

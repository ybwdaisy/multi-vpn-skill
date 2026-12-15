# Multi VPN Skill

在 macOS 上同时使用多家公司 VPN。用 `vpn` 查看服务、网卡和路由，配合 Clash Verge / Rev 让不同公司的域名走各自的隧道。

| 需求 | 安装方式 |
|---|---|
| 查看公司 VPN 路由，或解决锐捷全隧道与原版 Verge 的 TUN 冲突 | 单装 Multi VPN。需要锐捷分流时再启用 `vpn tun on` |
| 国内直连、AI 与 GitHub 代理、终端和 GUI 代理同步 | 单装 [Clash Smart Routing](https://github.com/ybwdaisy/clash-smart-routing-skill) |
| 同时需要以上功能 | 两者独立安装，自动协作，两个目录可以不相邻 |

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

仅从已有 `proxy intranet` 配置迁移时，请更新并运行支持 Multi VPN 的 Clash Smart Routing 管理器，连接旧 VPN，把上面的 setup 换成 `node scripts/vpn.cjs setup --verify https://portal.corp.example`。换成真实可用的内网地址。命令会备份旧配置，预检系统访问，再核对 Clash 的规则和 HTTP 响应。失败时恢复安装前的文件。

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

## 锐捷全隧道和 Clash Verge TUN 同时使用

适用于公司允许分流、锐捷占用两条 IPv4 半默认路由、Clash TUN 启动时报 `file exists` 的 Mac。单装本工具就能使用。使用标准的 `~/.config/multi-vpn`、Clash Verge 规则模式和系统代理，先关掉手动 TUN。已绑定锐捷公司后缀时只需开启一次。

```sh
vpn tun on
vpn status
vpn tun status
```

- `active · standalone` 表示 Multi VPN 已通过本机控制接口，在内核中临时加载公司域名规则和 TUN。按最长后缀优先，已断开的绑定仅拦截内网、保留地址及无法解析的请求，公网地址继续匹配后续规则。退出分流后恢复最新的 Verge 文件配置。订阅、节点、系统代理绕过和终端环境均保持原样。
- `active · bridge` 表示兼容的 Clash 管理器已经核对公司规则，Multi VPN 仅叠加临时 TUN。两个工具通过当前用户的本地快照协作，管理器加入或退出时先撤销旧的临时配置。
- `waiting-system-proxy` 先检查 Verge 的 HTTP 和 HTTPS 系统代理是否均指向本机混合端口。`waiting-rules` 等待管理器确认当前绑定。`user-config` 请检查手动 TUN、自定义嗅探、模式和端口。客户端开关与内核不一致时也会暂停，不自动覆盖手动配置。
- 首次启用需管理员确认，安装当前用户专用的系统助手 `/Library/LaunchDaemons/io.github.ybwdaisy.multi-vpn.scope.<uid>.plist`。它只管理物理网卡的四条接口作用域路由，不执行用户目录的脚本。默认安装不会启用。
- 锐捷连接后，后台核对物理网卡、网关、隧道接口、两条 /1 路由和 Clash 绑定。条件满足后，临时启用公网 IPv4 TUN 和 443 端口 TLS/QUIC 域名识别，保留私网、公司 VPN 路由和系统 DNS。订阅与客户端保存的配置不变。域名识别不解密内容。
- 如果原先未启用 Clash DNS，会在内核内临时按系统默认 IPv4 DNS 和各自路由网卡解析，不新增监听端口、不启用 Fake-IP、不修改 macOS DNS。原先已启用的自定义 Clash DNS 保持原状。
- `active` 表示已应用。锐捷断开会撤销托管配置和助手添加的路由，显示 `waiting-ruijie`。用户后台失联时系统助手根据心跳过期清理作用域路由。自定义 TUN 或已开启的域名识别可能显示 `user-config`，请先核对冲突。
- 启用时用显式代理和绕过显式代理两条路径访问 ChatGPT、Google 和 GitHub 的公开检测地址。失败后撤销本次配置并暂停，`vpn tun status` 可查失败阶段。排查后可再次执行 `vpn tun on`。此检查仅在应用时进行。不会每天主动切换节点或强制退出其他 VPN。
- `vpn tun off` 关闭自动分流并保留助手。`vpn tun remove` 同时卸载助手，需要管理员确认。升级前如要替换助手版本，先用原版本执行 `vpn tun remove`，升级完再启用。

四方共存建议先开 Verge 系统代理、Tailscale 和 OpenVPN，再连接锐捷。先检查其他 VPN 服务器和 Tailscale 控制服务的独立出口。本功能不代管其他 VPN 的服务器路由、登录或保活，也不接管 IPv6。重启或切换网络后重新检查 `vpn status`、`vpn doctor` 和 Tailscale 在线状态。系统代理正常不代表 TUN 生效，可用 `curl -4 --noproxy '*' -I https://github.com` 配合 Clash 连接面板查看实际入口。

## 工作方式与限制

单装且未进入锐捷自动分流时，macOS 和 VPN 客户端负责实际路由。工具读取系统服务和路由，诊断前缀冲突。网关没有下发目标网段时需先解决客户端接入问题。

与 Clash Smart Routing 同时使用时，后台通过系统网络事件和 15 秒兜底检查更新私有的 `~/.config/multi-vpn/routes.json`。Clash Skill 负责应用规则并排除 Fake-IP。两边都更新后，VPN 明确断开时，解析到公网地址的子域仍按常规规则分流，内网、保留地址和无法解析的请求会被拒绝。接口不明确、快照超过 45 秒或旧版未标记断开时，下一次成功同步会拒绝整个后缀。已有系统代理绕过项、NO_PROXY、已有连接和绕过 Clash 的应用仍受系统路由控制。Tailscale 与 Verge 共用时建议开启系统代理。

当前以 macOS NetworkExtension 服务标识识别接口。OpenVPN Connect 和 Tailscale 已实机识别。锐捷与 Clash Verge、OpenVPN、Tailscale 已在同一台 Mac 上联测，首次部署请用 `vpn status` 和真实 Git 站点核验。多个同类 VPN 或同名重叠网段需要核对实际路由。

## 更新与卸载

在安装目录更新代码并运行 `npm ci --ignore-scripts`、`node scripts/vpn.cjs setup`。同时安装 Clash Smart Routing 时，原有的 `proxy intranet list/add/remove` 和 `proxy doctor <域名>` 可继续使用。旧的精确绕过、JSON 诊断由 Clash Skill 提供。

`vpn uninstall` 移除托管命令、后台和规则快照，保留本地设置及备份。旧版 Clash 内网配置将在下一轮同步时重新生效。备份和本机配置仅留在用户目录。

从仓库根目录运行 `node --test tests/*.test.cjs`。测试使用模拟服务和域名。

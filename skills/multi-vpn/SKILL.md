---
name: multi-vpn
description: Diagnose macOS company VPN coexistence, route different intranet suffixes through OpenVPN Connect, Ruijie SSLVPN or Tailscale, and optionally integrate with Clash Verge/Rev. Use for VPN route conflicts, Fake-IP or migrations from proxy intranet.
---

# Multi VPN

Run `node scripts/vpn.cjs status --json` from this directory to inspect devices. Check the actual service origin with `node scripts/vpn.cjs doctor <origin>`. An open GUI does not prove a connected tunnel. Treat missing interfaces, ambiguous services, overlapping networks and wrong routes as separate findings.

For an authorized install, keep this directory stable, run `npm ci --ignore-scripts --no-audit --no-fund`, then `node scripts/vpn.cjs setup`. For an existing Clash zone, connect the original VPN and use `setup --verify <reachable HTTP(S) origin>` with the compatible Clash manager. Backups stay under the private config directory. The installed command is `~/.local/bin/vpn`.

Use `vpn add .corp.example --via openvpn`, `--via ruijie`, or `--via tailscale`. A leading dot excludes the apex. Use `--probe git.corp.example` for route-based inference. Bind a resolver with `--dns <IP>` only after checking its route. For a DNS-only exclusion use `--dns-only`. Use `vpn list`, `vpn remove <zone>` and `vpn uninstall` for lifecycle changes.

The agent publishes a versioned private snapshot. With the optional Clash manager, let it own the persistent domain rules. In standalone mode leave OS routing to the VPN clients unless the user has enabled the temporary Ruijie mode below. Check the system bypass list and NO_PROXY separately. When a VPN is confirmed disconnected, public destinations follow normal rules after synchronization with an updated Clash manager. Private, reserved and unresolved destinations stay blocked. Ambiguous or stale bindings block the whole zone. Do not change the default route, control user VPN logins, or switch unrelated clients as part of diagnosis.

Verify each company using its actual origin in the normal browser and terminal, check a deeper host, the apex and an external service. Report simulated and live results separately. Never publish personal domains, IPs, credentials, profiles, service UUIDs or snapshots.

## Optional Ruijie full-tunnel coexistence

Use only where split routing is permitted and the user has requested it. Multi VPN works with stock Verge without any other skill. Start with Verge in rule mode, its system proxy working and manual TUN disabled. Bind the company suffix via ruijie. The opt-in command `vpn tun on` requests macOS administrator authorization for the per-user scoped route LaunchDaemon. No privilege is granted to the Node agent. `vpn tun status` shows the current phase. `vpn tun off` revokes the overlay and lease. `vpn tun remove` removes the helper as well. Remove the old helper before updating its definition.

For this opt-in mode, use the bundled local Verge adapter. In standalone mode it adds temporary VPN rules and TUN in one runtime reload. In bridge mode it waits for verified domain rules and adds only TUN. Never copy the other skill or require adjacent installations. Check the active backend in `vpn tun status`. Respect manual TUN, sniffing and unknown system proxy configurations. If Clash DNS is disabled, use the current primary resolver’s IPv4 servers with their own interface routes in the temporary runtime only. Do not add a DNS listener or redirect system DNS. Wait for the actual physical gateway, full IPv4 routes and a current route lease. Never replace the default gateway or edit the subscription. On disconnect restore the latest client configuration and release only owned routes. Verify both paths with and without the explicit proxy and compare actual interfaces. Check OpenVPN transport routes and Tailscale online, DNS and peer state separately. Existing server pins may be temporary. Activation checks are not an always-on outage watchdog. Before live client changes arrange an independent time-limited rollback if the user needs a bounded outage window.

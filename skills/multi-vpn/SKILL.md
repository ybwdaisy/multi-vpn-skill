---
name: multi-vpn
description: Diagnose macOS company VPN coexistence, route different intranet suffixes through OpenVPN Connect, Ruijie SSLVPN or Tailscale, and optionally integrate with Clash Verge/Rev. Use for VPN route conflicts, Fake-IP or migrations from proxy intranet.
---

# Multi VPN

Run `node scripts/vpn.cjs status --json` from this directory to inspect devices. Check the actual service origin with `node scripts/vpn.cjs doctor <origin>`. An open GUI does not prove a connected tunnel. Treat missing interfaces, ambiguous services, overlapping networks and wrong routes as separate findings.

For an authorized install, keep this directory stable, run `npm ci --ignore-scripts --no-audit --no-fund`, then `node scripts/vpn.cjs setup`. For an existing Clash zone, connect the original VPN and use `setup --verify <reachable HTTP(S) origin>` with the compatible Clash manager. Backups stay under the private config directory. The installed command is `~/.local/bin/vpn`.

Use `vpn add .corp.example --via openvpn`, `--via ruijie`, or `--via tailscale`. A leading dot excludes the apex. Use `--probe git.corp.example` for route-based inference. Bind a resolver with `--dns <IP>` only after checking its route. For a DNS-only exclusion use `--dns-only`. Use `vpn list`, `vpn remove <zone>` and `vpn uninstall` for lifecycle changes.

The agent publishes a versioned private snapshot. Only the companion Clash manager writes the Clash overlay. In standalone mode, diagnose the OS routes and let the VPN clients manage them. Check the system bypass list and NO_PROXY separately. A disconnected managed zone is rejected inside Clash after synchronization. Do not change the default route, control user VPN logins, or switch unrelated clients as part of diagnosis.

Verify each company using its actual origin in the normal browser and terminal, check a deeper host, the apex and an external service. Report simulated and live results separately. Never publish personal domains, IPs, credentials, profiles, service UUIDs or snapshots.

# Multi-Tunnel deployment checklist

This checklist is for a fresh production deployment. Do not copy real credentials into Git.

## 1. Master

- [ ] Use a supported Debian/Ubuntu host and a dedicated, non-login service account.
- [ ] Clone the repository and install dependencies in a Python virtual environment.
- [ ] Create a local `.env` from `.env.example`; keep it outside version control.
- [ ] Generate independent random values for `MULTITUNNEL_SESSION_SECRET` and `MULTITUNNEL_API_TOKEN` (at least 32 characters each).
- [ ] Set a strong initial admin password (12+ characters); store it in a password manager.
- [ ] Set `MULTITUNNEL_COOKIE_SECURE=1` and `MULTITUNNEL_DEMO=0`.
- [ ] Run Uvicorn on loopback only; expose the panel through Nginx/Caddy with valid HTTPS.
- [ ] Restrict inbound firewall access to SSH and HTTPS. Do not expose the application port or internal APIs publicly.
- [ ] Enable the supplied systemd service after reviewing paths, ownership, and permissions.
- [ ] Configure encrypted/off-host backups and test a restore before production use.

## 2. Every Node

- [ ] Install only the core binaries and drivers that the node will actually use.
- [ ] Create a local `.env.agent` from `agent.env.example`.
- [ ] Use the exact Master URL, the current Master API token, and the node ID assigned by the panel.
- [ ] Keep `MULTITUNNEL_APPLY=0` for the first connection; verify heartbeat and desired-state responses.
- [ ] Back up existing sing-box/Xray, WireGuard, OpenVPN, and Unbound configurations.
- [ ] Verify the generated configuration with each core's own validator before enabling apply.
- [ ] Set `MULTITUNNEL_APPLY=1` only after a maintenance window and rollback plan are ready.
- [ ] Restrict DNS listeners and enforce the same allowlist at the host firewall; Unbound ACL alone is not a firewall.
- [ ] Keep Xray Stats API bound to loopback only.

## 3. Acceptance tests

- [ ] Create a test subscription and verify the generated links with supported clients.
- [ ] Verify device slot creation, revocation, and that revoked credentials stop working.
- [ ] Verify node offline/online alerts and Telegram notifications, if configured.
- [ ] Verify Xray traffic deltas and quota enforcement with a controlled test account.
- [ ] Verify DNS allow/deny behavior from both permitted and unpermitted source addresses.
- [ ] Verify backup restoration and service restart after reboot.
- [ ] Confirm logs contain no API tokens, passwords, private keys, or full subscription URLs.

## 4. Known release limitations

- Device Slots are not hardware-bound HWID.
- Per-user traffic accounting is currently implemented for Xray; sing-box per-user accounting is not available yet.
- DNS management currently provides one managed profile per node.
- Automatic failover is not implemented; node reassignment is an administrative rebalance operation.
- CI/unit tests do not replace integration tests on real Linux nodes and real core binaries.
- Two-factor authentication is intentionally not included in this release.

# AX Proxy Gateway Ultimate

Personal cloud internet proxy gateway supporting **HTTP**, **HTTPS CONNECT**, **SOCKS4**, **SOCKS4a**, and **SOCKS5** with mandatory authentication, SSRF/metadata protection, real-time monitoring, speed testing, automated diagnostics, and an optional **AX AdBlock** domain filter module.

## Architecture

- **Frontend (`src/`)**: React, TypeScript, Vite, Tailwind CSS, Lucide Icons, Recharts. Deployable to Netlify.
- **Backend (`server.ts`, `server/`)**: Express REST API + Server-Sent Events (SSE) telemetry stream + native TCP proxy engines:
  - `server/proxy/httpProxy.ts` — HTTP forwarding & HTTPS `CONNECT` (Basic `Proxy-Authorization`).
  - `server/proxy/socks4Proxy.ts` — SOCKS4 & SOCKS4a TCP `CONNECT` (User ID validation + remote DNS for `0.0.0.x`).
  - `server/proxy/socks5Proxy.ts` — SOCKS5 TCP `CONNECT` (RFC 1928/1929 username/password auth, IPv4, IPv6, domain names).
  - `server/security/` — `scrypt` password hashing, constant-time compare, Bearer session store, sliding-window rate limiter, brute-force lockout, and SSRF/private/metadata IP guard with DNS rebinding re-checks.
  - `server/adblock/` — Optional domain/suffix filter engine (zero-overhead bypass when OFF) and Smart Redirect Guard risk classifier.
  - `server/monitoring/` — Bounded OS CPU/RAM/traffic telemetry buffers (`1m`/`5m`/`1h`/`24h`) and real bounded speed test endpoints.
  - `server/diagnostics/` — Live automated checks against running proxy TCP ports, auth enforcement, SSRF guards, rate limits, and AdBlock.

## Environment Variables

Copy `.env.example` and configure these in Railway / Netlify (never commit real secrets):

| Variable | Description |
| --- | --- |
| `PORT` | HTTP API/dashboard port (default `3000`). |
| `HTTP_PROXY_PORT` | Native HTTP/HTTPS CONNECT listener port (default `10808`). |
| `SOCKS4_PROXY_PORT` | Native SOCKS4/4a listener port (default `10804`). |
| `SOCKS5_PROXY_PORT` | Native SOCKS5 listener port (default `10805`). |
| `PUBLIC_PROXY_HOST` | Public hostname assigned by Railway TCP Proxy. |
| `PROXY_USERNAME` | Username / User ID required by proxy clients. |
| `PROXY_PASSWORD_HASH` | `scrypt:<salt>:<hex>` hash for proxy authentication. |
| `ADMIN_SECRET` | Admin password overriding first-run dashboard claim flow. |
| `MAX_CONNECTIONS` | Max concurrent active proxy sockets (default `200`). |
| `CONNECTION_TIMEOUT` | Upstream connect timeout in ms (default `15000`). |
| `ALLOWED_DESTINATION_PORTS` | Comma-separated outbound destination port allowlist. |
| `FRONTEND_ORIGIN` | Allowed Netlify origin for CORS. |
| `ADBLOCK_ENABLED` | Optional override (`true` / `false`) for AX AdBlock. |
| `VITE_API_BASE_URL` | Railway API URL set in Netlify environment variables. |

To generate a `PROXY_PASSWORD_HASH`:
```bash
node -e "import('crypto').then(c=>{const s=c.randomBytes(16).toString('hex');console.log('scrypt:'+s+':'+c.scryptSync(process.argv[1],s,64).toString('hex'))})" "your-password"
```

## Platform Notes & Limitations

- **Railway TCP Proxy**: Railway assigns one public TCP proxy hostname/port per exposed internal TCP port. On Railway's Hobby/Pro plans, expose the internal ports you use (`10808` for HTTP/CONNECT, `10805` for SOCKS5, `10804` for SOCKS4/4a) and enter the Railway TCP Proxy host/port in `PUBLIC_PROXY_HOST` and Settings.
- **Netlify**: Only hosts the static React dashboard. Do not attempt to run SOCKS/TCP proxies through Netlify Functions.
- **Android**: Built-in Android Wi-Fi manual proxy settings only support HTTP proxies for apps that respect system settings; global SOCKS5 requires a compatible client app (e.g. Tun2Socks / SagerNet / NekoBox).
- **SOCKS5 UDP ASSOCIATE**: Cleanly rejected (`0x07 Command not supported`) unless explicitly implemented.
- **AX AdBlock & Redirect Guard**: Proxy-layer filtering operates strictly on domain names without TLS interception. Cosmetic HTTPS element hiding and browser navigation confirmation warnings require a browser extension.

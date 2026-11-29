# 🛡️ PartLock Server

> High-security, cryptographically verified relay backend for the **PartLock Study Focus Accountability System**.

PartLock Server coordinates real-time communication between the **Supervisor Controller** and the **Partner Client** Android applications. It cryptographically validates all lock, unlock, and policy commands using **ECDSA P-256**, enforces a strict **3-day fail-safe limit**, and delivers real-time tamper alerts over WebSockets.

---

## 🏗️ Architecture

```
┌─────────────────────────┐                   ┌─────────────────────────┐
│   Controller Android    │                   │   Partner Client App    │
│  (Accountability Partner)│                   │      (Locked Phone)     │
└────────────┬────────────┘                   └────────────▲────────────┘
             │                                             │
      ECDSA P-256 Signed                            WebSocket & REST
       HTTP POST Requests                            Relayed Events
             │                                             │
             ▼                                             │
   ┌───────────────────────────────────────────────────────┴───┐
   │                     PartLock Server                       │
   │  ┌──────────────────────┐    ┌─────────────────────────┐  │
   │  │   ECC P-256 Engine   │    │  3-Day Fail-Safe Guard  │  │
   │  │ (Zero-Trust Validate)│    │  (Max 72h Lock Cap)     │  │
   │  └──────────────────────┘    └─────────────────────────┘  │
   │  ┌──────────────────────┐    ┌─────────────────────────┐  │
   │  │  WebSocket Hub (/ws) │    │   Tamper Alert Router   │  │
   │  └──────────────────────┘    └─────────────────────────┘  │
   └───────────────────────────────────────────────────────────┘
```

---

## ✨ Core Features

* **🔐 Zero-Trust ECC Verification:** All state-changing requests (`LOCK`, `UNLOCK`, `UPDATE_POLICY`) must be signed by the Controller's private key using `SHA256withECDSA` (Curve P-256 / prime256v1). Even the server cannot forge commands without the Controller's private key.
* **⏳ 3-Day (72h) Hard Fail-Safe Limit:** Hard-coded safeguard prevents any phone from being locked for longer than 72 hours under any circumstances, preventing partner stranding if the controller loses connection or battery.
* **🔁 Replay Attack Protection:** Every signed payload requires a unique random `nonce` and a fresh millisecond `timestamp` (validated within a ±5-minute window). Used nonces are permanently tracked in memory.
* **⚡ Real-Time WebSocket Hub (`/ws`):** Bidirectional event delivery with an automated 30-second heartbeat ping/pong to keep connections alive across mobile sleep cycles and battery optimizers.
* **🚨 Real-Time Tamper Alerts:** Instantly routes tamper notifications from the client (e.g. revoked overlay permissions, unauthorized settings access) to connected Controller sessions.

---

## 🚀 Quick Start

### Prerequisites
* [Node.js](https://nodejs.org/) v18.0.0 or higher
* npm (bundled with Node.js)

### Installation
Clone the repository and install dependencies:

```bash
git clone https://github.com/<your-username>/partlock-server.git
cd partlock-server
npm install
```

### Running the Server

#### Production mode:
```bash
npm start
```

#### Development mode (auto-reload on file change):
```bash
npm run dev
```

The server will start on port `3001` by default:
```
====================================================
🛡️  PartLock Server running on http://localhost:3001
📡 WebSocket endpoint at ws://localhost:3001/ws
🔐 ECC Verification: ECDSA P-256 enabled
⏳ Fail-Safe Max Lock TTL: 72 Hours (3 Days)
====================================================
```

### Environment Variables
Configure custom ports via `.env` or environment variables:
```bash
PORT=3001
HOST=0.0.0.0
```

### cPanel (Shared Server) Deployment
On cPanel (**Setup Node.js App**), **do not** start the server using **"Run JS script" -> `start` (`npm start`)** — that executes `node server.js` outside Passenger and attempts to bind `0.0.0.0:3001`.

Instead:
1. Set **Application startup file** to `app.cjs` (which sets `WS_PORT=45931` by default and boots `server.js`).
2. Click **Run NPM Install** in cPanel.
3. Click **Start App** (or **Restart**) at the top of the **Setup Node.js App** page.

#### WebSockets on Apache + Phusion Passenger
When running under Phusion Passenger, `server.js` calls `PhusionPassenger.configure({ autoInstall: false })` and binds the primary HTTP handler to `'passenger'`, while starting a dedicated localhost WebSocket listener on `127.0.0.1:45931/ws` (configurable via `WS_PORT`). Add this above the Passenger block in `public_html/.htaccess` so Apache `mod_proxy_wstunnel` proxies WebSocket upgrades cleanly:

```apache
# BEGIN PartLock WebSocket Proxy
<IfModule mod_rewrite.c>
  RewriteEngine On
  RewriteCond %{HTTP:Upgrade} =websocket [NC]
  RewriteRule ^ws/?$ ws://127.0.0.1:45931/ws [P,L]
</IfModule>
# END PartLock WebSocket Proxy
```

---

## 🧪 Testing

PartLock Server includes an end-to-end integration test (`test-ecc-flow.js`) that validates all 10 stages of the cryptographic and relay workflow:

```bash
npm test
```

### Test Coverage:
1. Controller ECC P-256 Keypair generation (`prime256v1`).
2. Client 6-digit PIN pairing registration.
3. Controller PIN verification & public key pinning.
4. Installed applications inventory upload.
5. Cryptographic `LOCK_DEVICE` payload signing.
6. Server signature verification with DER / IEEE P1363 fallback.
7. Strict 3-day fail-safe capping (verifies 10-day requested locks are clamped to 72 hours).
8. Replay attack rejection (reused nonces are rejected).
9. Tamper alert logging and WebSocket routing.
10. Controller `UNLOCK_DEVICE` signature verification and release.

---

## 📡 REST API Reference

### Health Check
* **`GET /api/health`**
  * Response: `{ "status": "ok", "time": 1793966000000 }`

---

### Pairing Workflow

* **`POST /api/pair/init`**
  * Client requests a 6-digit numeric PIN for discovery.
  * Body: `{ "deviceId": "dev_12345", "deviceName": "Partner Phone" }`
  * Response: `{ "pairingCode": "489201", "deviceId": "dev_12345" }`

* **`POST /api/pair/confirm`**
  * Controller submits the 6-digit PIN along with its base64-encoded ECC public key.
  * Body: `{ "pairingCode": "489201", "controllerPublicKey": "MFkwEwYHK..." }`
  * Response: `{ "success": true, "device": { ... } }`
  * *Emits `PAIRING_SUCCESS` over WebSocket to the partner device.*

---

### Device Management

* **`GET /api/devices`**
  * List all registered and paired devices.

* **`GET /api/devices/:id`**
  * Get current lock state, allowed apps, blocked apps, and tamper alerts for a device.

* **`POST /api/devices/:id/apps`**
  * Partner phone syncs its installed applications list.
  * Body:
    ```json
    {
      "apps": [
        { "packageName": "com.instagram.android", "label": "Instagram", "isSystemApp": false, "category": "Social" },
        { "packageName": "com.android.calculator2", "label": "Calculator", "isSystemApp": true, "category": "Productivity" }
      ]
    }
    ```

---

### Cryptographically Signed Actions (ECC P-256)

All signed requests require a canonical JSON payload and a base64-encoded signature generated by the Controller's private key.

#### Canonical Payload Format
```json
{
  "action": "LOCK_DEVICE",
  "deviceId": "dev_12345",
  "nonce": "nc_random_string",
  "timestamp": 1793966000000,
  "params": {
    "durationHours": 4,
    "expiresAt": 1793980400000,
    "allowedPackages": ["com.android.calculator2"],
    "blockedPackages": ["com.instagram.android"],
    "reason": "Study Session"
  }
}
```

* **`POST /api/devices/:id/lock`**
  * Body: `{ "payload": { ... }, "signature": "<base64>" }`
  * Verifies ECDSA signature against pinned Controller public key.
  * Clamps `expiresAt` to a maximum of `now + 72 hours`.
  * *Broadcasts `COMMAND_LOCK` to partner device.*

* **`POST /api/devices/:id/unlock`**
  * Body: `{ "payload": { "action": "UNLOCK_DEVICE", ... }, "signature": "<base64>" }`
  * Verifies ECDSA signature.
  * Sets device lock status to unlocked.
  * *Broadcasts `COMMAND_UNLOCK` to partner device.*

* **`POST /api/devices/:id/policy`**
  * Body: `{ "payload": { "action": "UPDATE_POLICY", ... }, "signature": "<base64>" }`
  * Updates allowed and blocked application lists.
  * *Broadcasts `POLICY_UPDATED` to partner device.*

---

### Tamper & Security Alerts

* **`POST /api/devices/:id/alerts`**
  * Client reports bypass attempts or revoked permissions.
  * Types: `OVERLAY_PERMISSION_REVOKED`, `SETTINGS_TAMPER`, `INVALID_SIGNATURE_ATTEMPT`.
  * *Broadcasts `TAMPER_ALERT` immediately to Controller.*

* **`POST /api/devices/:id/alerts/ack`**
  * Controller acknowledges and clears active alerts.

---

## 🌐 WebSocket Protocol (`/ws`)

### Connection Identification
Immediately after connecting, clients must send an `IDENTIFY` packet:
```json
{
  "type": "IDENTIFY",
  "role": "controller" | "client",
  "deviceId": "dev_12345"
}
```

### Downstream Server Messages
| Event Type | Target | Description |
|---|---|---|
| `DEVICE_STATE` | Client / Controller | Initial state snapshot on connection |
| `PAIRING_SUCCESS` | Client | Signals successful pairing with Controller public key |
| `COMMAND_LOCK` | Client | Verified lock command containing signed payload & signature |
| `COMMAND_UNLOCK` | Client | Verified early release command |
| `POLICY_UPDATED` | Client | New blocked / allowed app rule set |
| `APPS_UPDATED` | Controller | Updated app inventory scanned from partner phone |
| `TAMPER_ALERT` | Controller | Real-time alert when client detects bypass attempts |

---

## 🚢 Deployment Guide

### Deploying to Cloud (Render / Railway / Fly.io / VPS)

PartLock Server is a lightweight standalone Node.js process requiring no external database:

1. Push this folder to a GitHub repository.
2. In your cloud dashboard (e.g. [Render](https://render.com) or [Railway](https://railway.app)):
   * **Build Command:** `npm install`
   * **Start Command:** `npm start`
   * **Environment Variables:** `PORT=3001`
3. Copy your public service URL (e.g. `https://partlock-server.onrender.com`).
4. Enter this URL in both the **Controller** and **Client** Android apps under **Server Address & IP**.

### Deploying on Local Wi-Fi
If both phones are on the same local Wi-Fi network:
1. Run `ipconfig` (Windows) or `ifconfig` (macOS/Linux) to find your local IP (e.g. `192.168.1.50`).
2. Run `npm start`.
3. In both Android apps, enter `http://192.168.1.50:3001`.

---

## 🔒 Security Principles

1. **No Shared Secrets:** Authentication relies solely on asymmetric ECC cryptography. Private keys are securely generated on the Controller device and never leave it.
2. **Deterministic Canonicalization:** Payloads are canonicalized with sorted keys prior to signing and verification, ensuring platform-independent byte consistency across Java, Android KeyStore, and Node.js WebCrypto.
3. **Hard-Capped Durations:** Regardless of user input or client parameters, the server mathematically clamps lock expiry timestamps to `now + 72 hours`.

---

## 📄 License

MIT License. Designed for consensual focus and study accountability.

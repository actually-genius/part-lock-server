import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DATA_FILE = path.join(__dirname, 'data.json');

const MAX_LOCK_DURATION_MS = 3 * 24 * 60 * 60 * 1000; // 3 Days in milliseconds (259,200,000 ms)

class Store {
  constructor() {
    this.devices = new Map(); // deviceId -> deviceData
    this.usedNonces = new Set(); // Prevent replay attacks
    this.load();
  }

  load() {
    try {
      if (fs.existsSync(DATA_FILE)) {
        const raw = fs.readFileSync(DATA_FILE, 'utf-8');
        const parsed = JSON.parse(raw);
        for (const [id, data] of Object.entries(parsed.devices || {})) {
          this.devices.set(id, data);
        }
        console.log(`[Store] Loaded ${this.devices.size} device records from disk.`);
      }
    } catch (e) {
      console.warn('[Store] Failed to load data.json, starting fresh:', e.message);
    }
  }

  save() {
    try {
      const obj = {
        devices: Object.fromEntries(this.devices)
      };
      fs.writeFileSync(DATA_FILE, JSON.stringify(obj, null, 2), 'utf-8');
    } catch (e) {
      console.error('[Store] Save failed:', e.message);
    }
  }

  // Create a pending pairing request from client
  createPairingCode(deviceId, deviceName = 'Xiaomi Device') {
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    const existing = this.devices.get(deviceId) || {};

    const deviceData = {
      ...existing,
      deviceId,
      deviceName,
      pairingCode: code,
      isPaired: existing.isPaired || false,
      controllerPublicKey: existing.controllerPublicKey || null,
      lastSeen: Date.now(),
      apps: existing.apps || [],
      policy: existing.policy || {
        allowedPackages: ['com.android.phone', 'com.android.calculator2', 'com.miui.calculator'],
        blockedPackages: []
      },
      lockState: existing.lockState || {
        isLocked: false,
        lockedAt: null,
        expiresAt: null,
        sessionNonce: null
      },
      alerts: existing.alerts || []
    };

    this.devices.set(deviceId, deviceData);
    this.save();
    return code;
  }

  // Pair controller with client via pairing code
  pairWithCode(pairingCode, controllerPublicKey) {
    for (const [id, dev] of this.devices.entries()) {
      if (dev.pairingCode === pairingCode) {
        dev.isPaired = true;
        dev.controllerPublicKey = controllerPublicKey;
        dev.pairingCode = null; // Consume code
        this.devices.set(id, dev);
        this.save();
        return dev;
      }
    }
    return null;
  }

  getDevice(deviceId) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;
    this.checkFailSafeExpiration(dev);
    return dev;
  }

  listDevices() {
    const list = [];
    for (const dev of this.devices.values()) {
      this.checkFailSafeExpiration(dev);
      list.push(dev);
    }
    return list;
  }

  updateAppInventory(deviceId, apps) {
    const dev = this.devices.get(deviceId);
    if (!dev) return false;
    dev.apps = apps;
    dev.lastSeen = Date.now();
    this.devices.set(deviceId, dev);
    this.save();
    return true;
  }

  // Check and apply 3-day automatic fail-safe unlock
  checkFailSafeExpiration(dev) {
    if (dev.lockState && dev.lockState.isLocked) {
      const now = Date.now();
      if (now >= dev.lockState.expiresAt) {
        console.log(`[Store] 3-Day Fail-Safe triggered for device ${dev.deviceId}. Auto-unlocking.`);
        dev.lockState.isLocked = false;
        dev.lockState.lockedAt = null;
        dev.lockState.expiresAt = null;
        dev.lockState.autoUnlocked = true;
        this.save();
      }
    }
  }

  lockDevice(deviceId, params, nonce) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;

    if (this.usedNonces.has(nonce)) {
      throw new Error('Replay attack detected: Nonce already used');
    }
    this.usedNonces.add(nonce);

    const now = Date.now();
    // Cap lock duration strictly at 3 days (MAX_LOCK_DURATION_MS)
    const requestedExpiresAt = params.expiresAt ? Number(params.expiresAt) : (now + MAX_LOCK_DURATION_MS);
    const expiresAt = Math.min(requestedExpiresAt, now + MAX_LOCK_DURATION_MS);

    dev.lockState = {
      isLocked: true,
      lockedAt: now,
      expiresAt: expiresAt,
      sessionNonce: nonce,
      reason: params.reason || 'Study Focus Session'
    };

    if (params.allowedPackages) dev.policy.allowedPackages = params.allowedPackages;
    if (params.blockedPackages) dev.policy.blockedPackages = params.blockedPackages;

    this.devices.set(deviceId, dev);
    this.save();
    return dev;
  }

  unlockDevice(deviceId, nonce) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;

    if (this.usedNonces.has(nonce)) {
      throw new Error('Replay attack detected: Nonce already used');
    }
    this.usedNonces.add(nonce);

    dev.lockState = {
      isLocked: false,
      lockedAt: null,
      expiresAt: null,
      sessionNonce: null,
      reason: null
    };

    this.devices.set(deviceId, dev);
    this.save();
    return dev;
  }

  updatePolicy(deviceId, allowedPackages, blockedPackages, nonce) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;

    if (this.usedNonces.has(nonce)) {
      throw new Error('Replay attack detected: Nonce already used');
    }
    this.usedNonces.add(nonce);

    dev.policy.allowedPackages = allowedPackages;
    dev.policy.blockedPackages = blockedPackages;
    this.devices.set(deviceId, dev);
    this.save();
    return dev;
  }

  addAlert(deviceId, alertType, details) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;

    const alert = {
      id: 'alt_' + Date.now() + '_' + Math.random().toString(36).substr(2, 5),
      timestamp: Date.now(),
      alertType, // e.g. 'OVERLAY_PERMISSION_REVOKED', 'SETTINGS_TAMPER', 'FORCE_STOP_ATTEMPT'
      details,
      acknowledged: false
    };

    if (!dev.alerts) dev.alerts = [];
    dev.alerts.unshift(alert);
    // Keep last 50 alerts
    if (dev.alerts.length > 50) dev.alerts.pop();

    this.devices.set(deviceId, dev);
    this.save();
    return alert;
  }

  acknowledgeAlerts(deviceId) {
    const dev = this.devices.get(deviceId);
    if (!dev) return false;
    if (dev.alerts) {
      dev.alerts.forEach(a => { a.acknowledged = true; });
    }
    this.save();
    return true;
  }
}

export const store = new Store();

import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');

const MAX_LOCK_DURATION_MS = 3 * 24 * 60 * 60 * 1000; // 3 Days in milliseconds (259,200,000 ms)

class Store {
  constructor() {
    this.devices = new Map(); // deviceId -> deviceData
    this.usedNonces = new Map(); // nonce -> timestamp (with TTL cleanup)
    this.config = {
      acceptIconUploads: process.env.ACCEPT_ICON_UPLOADS !== 'false'
    };
    this.load();
  }

  load() {
    try {
      if (fs.existsSync(DATA_FILE)) {
        const raw = fs.readFileSync(DATA_FILE, 'utf-8');
        const parsed = JSON.parse(raw);
        if (parsed.config && typeof parsed.config === 'object') {
          this.config = {
            acceptIconUploads: true,
            ...parsed.config
          };
        }
        for (const [id, data] of Object.entries(parsed.devices || {})) {
          // If legacy plaintext app array is present, wipe to null to maintain zero plaintext on server
          if (Array.isArray(data.apps)) {
            data.apps = null;
          }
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
        config: this.config,
        devices: Object.fromEntries(this.devices)
      };
      fs.writeFileSync(DATA_FILE, JSON.stringify(obj, null, 2), 'utf-8');
    } catch (e) {
      console.error('[Store] Save failed:', e.message);
    }
  }

  // Check and purge expired nonces older than 10 minutes (TTL)
  checkAndRecordNonce(nonce, timestamp = Date.now()) {
    if (!nonce || typeof nonce !== 'string') {
      throw new Error('Nonce is required');
    }

    // ATOMIC LOCKING: Synchronous operations on a single-threaded Node.js event loop
    // act as a mutex for this memory, preventing race conditions here.
    if (this.usedNonces.has(nonce)) {
      throw new Error('Replay attack detected: Nonce already used');
    }
    
    // Purge logic
    const now = Date.now();
    for (const [n, ts] of this.usedNonces.entries()) {
      if (now - ts > 10 * 60 * 1000) {
        this.usedNonces.delete(n);
      }
    }
    
    this.usedNonces.set(nonce, timestamp);
  }

  isBase64(str) {
    if (typeof str !== 'string' || str.length === 0) return false;
    const base64Regex = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
    return base64Regex.test(str);
  }

  // Create a pending pairing request from client
  createPairingCode(deviceId, deviceName = 'Android Device', clientPublicKey = null) {
    if (!deviceId) throw new Error('deviceId is required');
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    const existing = this.devices.get(deviceId) || {};
    const clientToken = existing.clientToken || crypto.randomBytes(32).toString('hex');

    const deviceData = {
      ...existing,
      deviceId,
      deviceName,
      clientPublicKey: clientPublicKey || existing.clientPublicKey || null,
      clientToken,
      pairingCode: code,
      pairingCodeExpiresAt: Date.now() + 10 * 60 * 1000, // 10 minutes TTL
      isPaired: existing.isPaired || false,
      controllers: existing.controllers || {}, // Map: controllerPublicKey -> { publicKey, authToken, name, permissions }
      lastSeen: Date.now(),
      apps: (existing.apps && existing.apps.e2e) ? existing.apps : null,
      policy: existing.policy || {
        allowedPackages: ['com.android.phone', 'com.android.calculator2', 'com.miui.calculator'],
        blockedPackages: []
      },
      lockState: existing.lockState || {
        isLocked: false,
        lockedAt: null,
        expiresAt: null,
        sessionNonce: null,
        reason: null
      },
      alerts: existing.alerts || []
    };

    this.devices.set(deviceId, deviceData);
    this.save();
    return { pairingCode: code, clientToken };
  }

  // Pair controller with client via pairing code and controller public key
  pairWithCode(pairingCode, controllerPublicKey) {
    const now = Date.now();
    for (const [id, dev] of this.devices.entries()) {
      if (dev.pairingCode === pairingCode) {
        if (dev.pairingCodeExpiresAt && now > dev.pairingCodeExpiresAt) {
          // Explicitly clear expired code
          dev.pairingCode = null;
          dev.pairingCodeExpiresAt = null;
          this.devices.set(id, dev);
          this.save();
          return null; // Expired code
        }
        
        // Single-consumer atomicity check
        if (!dev.pairingCode) return null; // Already consumed
        
        dev.isPaired = true;
        
        // Add new controller
        dev.controllers[controllerPublicKey] = {
          publicKey: controllerPublicKey,
          authToken: crypto.randomBytes(32).toString('hex'),
          name: 'Controller',
          permissions: { canLock: true, canUnlock: true, canUpdatePolicy: true, canAckAlerts: true }
        };
        // Synchronize legacy device authToken with the newly created controller token for backward compatibility
        dev.authToken = dev.controllers[controllerPublicKey].authToken;
        
        dev.pairingCode = null; // Consume code
        dev.pairingCodeExpiresAt = null;
        this.devices.set(id, dev);
        this.save();
        return dev;
      }
    }
    return null;
  }

  getDevice(deviceId) {
    const dev = this.devices.get(deviceId);
    if (!dev) {
        console.error(`[StoreDebug] Device ${deviceId} not found. Map size: ${this.devices.size}`);
        return null;
    }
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

  findDevicesByAuthToken(authToken) {
    if (!authToken) return [];
    const result = [];
    for (const dev of this.devices.values()) {
      this.checkFailSafeExpiration(dev);
      if (dev.authToken === authToken) {
        result.push(dev);
      }
    }
    return result;
  }

  // Update client app inventory strictly with opaque ciphertext
  updateAppInventory(deviceId, encryptedPayload) {
    const dev = this.devices.get(deviceId);
    if (!dev) return false;

    // Strict validation: Reject plaintext arrays or invalid ciphertext objects
    if (
      !encryptedPayload ||
      Array.isArray(encryptedPayload) ||
      Array.isArray(encryptedPayload.apps) ||
      encryptedPayload.e2e !== true ||
      typeof encryptedPayload.iv !== 'string' ||
      typeof encryptedPayload.ciphertext !== 'string' ||
      typeof encryptedPayload.tag !== 'string' ||
      !this.isBase64(encryptedPayload.iv) ||
      !this.isBase64(encryptedPayload.ciphertext) ||
      !this.isBase64(encryptedPayload.tag)
    ) {
      throw new Error('Invalid encrypted payload structure. Expected { e2e: true, iv, ciphertext, tag } with valid Base64');
    }

    dev.apps = {
      e2e: true,
      iv: encryptedPayload.iv,
      ciphertext: encryptedPayload.ciphertext,
      tag: encryptedPayload.tag,
      updatedAt: Date.now()
    };
    dev.lastSeen = Date.now();
    this.devices.set(deviceId, dev);
    this.save();
    return true;
  }

  getAppInventory(deviceId) {
    const dev = this.devices.get(deviceId);
    if (!dev || !dev.apps) return null;
    return dev.apps;
  }

  // Check and apply 3-day automatic fail-safe unlock
  checkFailSafeExpiration(dev) {
    if (dev.lockState && dev.lockState.isLocked) {
      const now = Date.now();
      if (dev.lockState.expiresAt && now >= dev.lockState.expiresAt) {
        console.log(`[Store] 3-Day Fail-Safe triggered for device ${dev.deviceId}. Auto-unlocking.`);
        dev.lockState.isLocked = false;
        dev.lockState.lockedAt = null;
        dev.lockState.expiresAt = null;
        dev.lockState.autoUnlocked = true;
        // Do not save here to avoid I/O blocking in read-only requests
      }
    }
  }

  lockDevice(deviceId, params = {}, nonce) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;

    // Nonce check is already performed in server.js
    // this.checkAndRecordNonce(nonce, Date.now());

    const now = Date.now();
    // Cap lock duration strictly at 3 days (MAX_LOCK_DURATION_MS)
    const requestedExpiresAt = params.expiresAt ? Number(params.expiresAt) : (now + MAX_LOCK_DURATION_MS);
    const expiresAt = Math.min(requestedExpiresAt, now + MAX_LOCK_DURATION_MS);

    const mode = params.mode || params.lockdownMode || (dev.lockState && dev.lockState.mode) || 'APPS_LOCKDOWN';
    dev.lockState = {
      isLocked: true,
      lockedAt: now,
      expiresAt: expiresAt,
      sessionNonce: nonce,
      reason: params.reason || 'Study Focus Session',
      mode
    };

    if (params.allowedPackages && Array.isArray(params.allowedPackages) && params.allowedPackages.length > 0) {
      dev.policy.allowedPackages = params.allowedPackages;
    }
    if (params.blockedPackages && Array.isArray(params.blockedPackages) && params.blockedPackages.length > 0) {
      dev.policy.blockedPackages = params.blockedPackages;
    }

    this.devices.set(deviceId, dev);
    this.save();
    return dev;
  }

  unlockDevice(deviceId, nonce) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;

    // Nonce check is already performed in server.js
    // this.checkAndRecordNonce(nonce, Date.now());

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

    // Nonce check is already performed in server.js
    // this.checkAndRecordNonce(nonce, Date.now());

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

  getIconUploadsAccepted() {
    return this.config && this.config.acceptIconUploads !== false;
  }

  setIconUploadsAccepted(accepted) {
    this.config.acceptIconUploads = Boolean(accepted);
    this.save();
    return this.config.acceptIconUploads;
  }

  saveDeviceIcons(deviceId, iconsMap) {
    const dev = this.devices.get(deviceId);
    if (!dev) throw new Error('Device not found');
    if (!dev.icons) dev.icons = {};

    let count = 0;
    if (iconsMap && typeof iconsMap === 'object') {
      for (const [pkg, base64Str] of Object.entries(iconsMap)) {
        if (typeof pkg === 'string' && typeof base64Str === 'string' && base64Str.length > 0) {
          // Cap at 500KB per icon
          if (base64Str.length <= 500 * 1024) {
            dev.icons[pkg] = base64Str;
            count++;
          }
        }
      }
    }

    this.devices.set(deviceId, dev);
    this.save();
    return count;
  }

  getDeviceIcons(deviceId) {
    const dev = this.devices.get(deviceId);
    if (!dev) return null;
    return dev.icons || {};
  }

  deleteDevice(deviceId) {
    if (!deviceId) return false;
    const existed = this.devices.has(deviceId);
    if (existed) {
      this.devices.delete(deviceId);
      this.save();
      console.log(`[Store] Purged all traces of device ${deviceId} from storage.`);
    }
    return existed;
  }
}

export const store = new Store();

import http from 'http';
import path from 'path';
import { WebSocketServer, WebSocket } from 'ws';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { store } from './store.js';
import { verifySignature, isValidEcPublicKey } from './crypto/ecc.js';

// --- NATIVE ROUTER ---
export class Router {
  constructor() {
    this.routes = [];
  }

  add(method, pathPattern, ...handlers) {
    const paramNames = [];
    const regexSource = '^' + pathPattern.replace(/:([a-zA-Z0-9_]+)/g, (_, name) => {
      paramNames.push(name);
      return '([^/]+)';
    }) + '$';

    this.routes.push({
      method: method.toUpperCase(),
      pathPattern,
      regex: new RegExp(regexSource),
      paramNames,
      handlers
    });
  }

  get(path, ...handlers) { this.add('GET', path, ...handlers); }
  post(path, ...handlers) { this.add('POST', path, ...handlers); }
  put(path, ...handlers) { this.add('PUT', path, ...handlers); }
  delete(path, ...handlers) { this.add('DELETE', path, ...handlers); }

  match(method, pathname) {
    const upperMethod = method.toUpperCase();
    for (const route of this.routes) {
      if (route.method !== upperMethod) continue;
      const match = pathname.match(route.regex);
      if (match) {
        const params = {};
        route.paramNames.forEach((name, index) => {
          params[name] = decodeURIComponent(match[index + 1]);
        });
        return { handlers: route.handlers, params, route };
      }
    }
    return null;
  }

  hasPath(pathname) {
    return this.routes.some(route => route.regex.test(pathname));
  }
}

// --- CORS & BODY PARSER HELPERS ---
export function applyCorsHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With, X-Client-Token, X-Client-Signature, Accept');
  res.setHeader('Access-Control-Max-Age', '86400');
}

export function parseJsonBody(req, maxBytes = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const contentLength = req.headers['content-length'];
    if (contentLength && parseInt(contentLength, 10) > maxBytes) {
      const err = new Error('Payload Too Large');
      err.statusCode = 413;
      return reject(err);
    }

    const chunks = [];
    let receivedBytes = 0;

    req.on('data', (chunk) => {
      receivedBytes += chunk.length;
      if (receivedBytes > maxBytes) {
        req.pause();
        req.destroy();
        const err = new Error('Payload Too Large');
        err.statusCode = 413;
        return reject(err);
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf-8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        resolve(parsed);
      } catch {
        const err = new Error('Invalid JSON payload');
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on('error', (err) => {
      err.statusCode = 400;
      reject(err);
    });
  });
}

// Constant-time token comparison helper
export function safeCompareTokens(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function extractBearerToken(req) {
  const authHeader = req.headers['authorization'] || req.headers['Authorization'];
  if (!authHeader) return null;
  const parts = authHeader.trim().split(' ');
  if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
    return parts[1].trim();
  }
  return null;
}

// Controller Authorization Guard
function authenticateController(req, res, deviceId) {
  console.error(`[AuthDebug] Authenticating ${deviceId}. Headers:`, Object.keys(req.headers));
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Unauthorized: Controller not verified for this device' });
    return null;
  }

  const dev = store.getDevice(deviceId);
  console.error(`[AuthDebug] Found dev: ${!!dev}, isPaired: ${dev?.isPaired}. Controllers:`, dev ? Object.keys(dev.controllers || {}) : 'None');
  if (!dev || !dev.isPaired) {
    console.log(`[AuthDebug] Auth failed for ${deviceId}: dev found? ${!!dev}, isPaired: ${dev?.isPaired}`);
    res.status(401).json({ error: 'Unauthorized: Controller not verified for this device' });
    return null;
  }

  // Support multiple controllers (check first)
  if (dev.controllers) {
    for (const [pubKey, controller] of Object.entries(dev.controllers)) {
      if (safeCompareTokens(token, controller.authToken)) {
        return { ...dev, authenticatedController: controller };
      }
    }
    console.log(`[AuthDebug] Controller token mismatch for ${deviceId}. AuthToken tried: ${token.substring(0, 8)}..., Available tokens:`, Object.values(dev.controllers).map(c => c.authToken.substring(0, 8)));
  }

  // Support legacy authToken
  if (dev.authToken && safeCompareTokens(token, dev.authToken)) {
    return { ...dev, authenticatedController: { permissions: { canLock: true, canUnlock: true, canUpdatePolicy: true, canAckAlerts: true } } };
  }

  // Support multiple controllers
  if (dev.controllers) {
    for (const [pubKey, controller] of Object.entries(dev.controllers)) {
      if (safeCompareTokens(token, controller.authToken)) {
        return { ...dev, authenticatedController: controller };
      }
    }
    console.log(`[AuthDebug] Controller token mismatch for ${deviceId}. AuthToken tried: ${token.substring(0, 8)}..., Available tokens:`, Object.values(dev.controllers).map(c => c.authToken.substring(0, 8)));
  } else {
    console.log(`[AuthDebug] No controllers map found for ${deviceId}`);
  }

  console.log(`[AuthDebug] Auth failed for ${deviceId}: Token match failed. Device Token: ${dev.authToken?.substring(0, 8)}...`);
  res.status(403).json({ error: 'CONTROLLER_403: Unauthorized: Controller not verified for this device' });
  return null;
}

// Client Device Authentication Guard
function authenticateClient(req, res, deviceId) {
  const token = extractBearerToken(req) || req.headers['x-client-token'] || req.headers['X-Client-Token'];
  if (!token) {
    res.status(401).json({ error: 'Unauthorized: Client token invalid or missing' });
    return null;
  }

  const dev = store.getDevice(deviceId);
  if (!dev || !dev.clientToken) {
    res.status(401).json({ error: 'Unauthorized: Client token invalid or missing' });
    return null;
  }

  if (!safeCompareTokens(token, dev.clientToken)) {
    res.status(403).json({ error: 'Unauthorized: Invalid client token' });
    return null;
  }

  return dev;
}

// --- DISPATCHER FACTORY ---
export function createDispatcher(router) {
  return async function handleRequest(req, res) {
    applyCorsHeaders(res);

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // Augment response ergonomics
    res.status = function(code) {
      this.statusCode = code;
      return this;
    };

    res.json = function(data, statusCode) {
      const code = statusCode || this.statusCode || 200;
      const jsonStr = JSON.stringify(data);
      applyCorsHeaders(this);
      this.writeHead(code, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(jsonStr)
      });
      this.end(jsonStr);
    };

    const host = req.headers.host || 'localhost';
    let parsedUrl;
    try {
        parsedUrl = new URL(req.url, `http://${host}`);
    } catch (e) {
        return res.status(400).json({ error: 'Invalid URL' });
    }
    let pathname;
    try {
      pathname = decodeURIComponent(parsedUrl.pathname);
    } catch (e) {
      return res.status(400).json({ error: 'Malformed URI' });
    }
    req.query = Object.fromEntries(parsedUrl.searchParams);

    // Body parsing with 10MB limit
    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
      try {
        req.body = await parseJsonBody(req, 10 * 1024 * 1024);
      } catch (err) {
        return res.status(err.statusCode || 400).json({ error: err.message });
      }
    } else {
      req.body = {};
    }

    // Route matching
    const match = router.match(req.method, pathname);
    if (!match) {
      if (router.hasPath(pathname)) {
        return res.status(405).json({ error: `Method ${req.method} not allowed` });
      }
      return res.status(404).json({ error: 'Not Found' });
    }

    req.params = match.params;

    // Execute handlers
    try {
      for (const handler of match.handlers) {
        let nextCalled = false;
        let handlerError = null;
        await handler(req, res, (err) => {
          nextCalled = true;
          if (err) handlerError = err;
        });
        if (handlerError) throw handlerError;
        if (!nextCalled) break;
      }
    } catch (err) {
      console.error(`[Server Error] ${req.method} ${pathname}:`, err);
      if (!res.headersSent) {
        res.status(err.statusCode || 500).json({ error: err.message || 'Internal Server Error' });
      }
    }
  };
}

// --- SERVER APP FACTORY ---
export function createServerApp(port) {
  const router = new Router();
  const connections = new Map(); // ws -> { role, deviceId, authenticated }

  function broadcastToDevice(deviceId, payload, targetRole = null) {
    const json = JSON.stringify(payload);
    for (const [ws, meta] of connections.entries()) {
      if (ws.readyState === WebSocket.OPEN) {
        const matchesDevice = !meta.deviceId || meta.deviceId === deviceId;
        const matchesRole = !targetRole || meta.role === targetRole;
        if (matchesDevice && matchesRole) {
          ws.send(json);
        }
      }
    }
  }

  // --- REST ROUTES ---

  // 1. Health check
  router.get('/api/health', (req, res) => {
    res.json({ status: 'ok', time: Date.now() });
  });

  // Server configuration
  router.get('/api/config', (req, res) => {
    res.json({
      acceptIconUploads: store.getIconUploadsAccepted()
    });
  });

  router.post('/api/config', (req, res) => {
    if (typeof req.body.acceptIconUploads === 'boolean') {
      store.setIconUploadsAccepted(req.body.acceptIconUploads);
    }
    res.json({
      acceptIconUploads: store.getIconUploadsAccepted()
    });
  });

  router.put('/api/config', (req, res) => {
    if (typeof req.body.acceptIconUploads === 'boolean') {
      store.setIconUploadsAccepted(req.body.acceptIconUploads);
    }
    res.json({
      acceptIconUploads: store.getIconUploadsAccepted()
    });
  });

  // 2. Client initiates pairing
  router.post('/api/pair/init', (req, res) => {
    const { deviceId, deviceName, clientPublicKey } = req.body;
    if (!deviceId) {
      return res.status(400).json({ error: 'deviceId is required' });
    }
    if (clientPublicKey && !isValidEcPublicKey(clientPublicKey)) {
      return res.status(400).json({ error: 'Invalid clientPublicKey - valid NIST P-256 SPKI required' });
    }

    const { pairingCode, clientToken } = store.createPairingCode(deviceId, deviceName || 'Android Device', clientPublicKey || null);
    console.log(`[Pairing] Created pairing code ${pairingCode} for device ${deviceId} (clientPublicKey: ${clientPublicKey ? 'present' : 'none'})`);
    res.json({ success: true, pairingCode, clientToken, deviceId, expiresIn: 600 });
  });

  // 3. Controller completes mutual pairing
  router.post('/api/pair/confirm', (req, res) => {
    const { pairingCode, controllerPublicKey, signature, timestamp, nonce } = req.body;
    if (!pairingCode) {
      return res.status(400).json({ error: 'pairingCode is required' });
    }
    if (!controllerPublicKey) {
      return res.status(400).json({ error: 'controllerPublicKey is required' });
    }

    if (!isValidEcPublicKey(controllerPublicKey)) {
      return res.status(400).json({ error: 'Invalid controllerPublicKey - valid NIST P-256 SPKI required' });
    }

    // Cryptographic verification if signature is present
    if (signature) {
      if (!timestamp || !nonce) {
        return res.status(400).json({ error: 'timestamp and nonce are required when signature is provided' });
      }

      // Check timestamp freshness (±5 minutes)
      const now = Date.now();
      if (Math.abs(now - Number(timestamp)) > 5 * 60 * 1000) {
        return res.status(400).json({ error: 'Payload timestamp expired' });
      }

      // Check nonce replay
      try {
        store.checkAndRecordNonce(nonce, Number(timestamp));
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }

      // Verify ECDSA signature against controllerPublicKey over canonicalized body
      const isSigValid = verifySignature(controllerPublicKey, req.body, signature);
      if (!isSigValid) {
        console.warn(`[Pairing] Rejected invalid ECC signature for pairing code ${pairingCode}`);
        return res.status(401).json({ error: 'Invalid ECC Signature - Unauthorized controller key' });
      }
      console.log(`[Pairing] Verified Controller ECC signature for code ${pairingCode}`);
    } else {
      console.log(`[Pairing] Confirming pairing for code ${pairingCode} with controllerPublicKey (direct)`);
    }

    const dev = store.pairWithCode(pairingCode, controllerPublicKey);
    if (!dev) {
      return res.status(400).json({ error: 'Invalid or expired pairing code' });
    }

    const controller = dev.controllers?.[controllerPublicKey];
    const controllerAuthToken = controller?.authToken;

    // Notify client over WebSocket
    broadcastToDevice(dev.deviceId, {
      type: 'PAIRING_SUCCESS',
      controllerPublicKey: controllerPublicKey,
      controllerAuthToken: controllerAuthToken,
      deviceId: dev.deviceId
    });

    // Return both the device auth token (legacy) and the newly created controller's auth token
    res.json({
      success: true,
      deviceId: dev.deviceId,
      deviceName: dev.deviceName,
      clientPublicKey: dev.clientPublicKey,
      authToken: dev.authToken,
      controllerAuthToken,
      device: dev
    });
  });

  // 4. List devices paired to caller's authToken
  router.get('/api/devices', (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      return res.status(401).json({ error: 'Unauthorized: Controller not verified' });
    }
    const devices = store.findDevicesByAuthToken(token);
    if (devices.length === 0) {
      return res.status(401).json({ error: 'Unauthorized: Controller not verified' });
    }
    res.json({ devices });
  });

  // 5. Get specific device details (Controller or Client Auth)
  router.get('/api/devices/:id', (req, res) => {
    const token = extractBearerToken(req) || req.headers['x-client-token'] || req.headers['X-Client-Token'];
    if (!token) {
      return res.status(401).json({ error: 'Unauthorized: Missing auth token' });
    }
    const dev = store.getDevice(req.params.id);
    if (!dev) {
      return res.status(404).json({ error: 'Device not found' });
    }
    // Check if clientToken matches
    if (dev.clientToken && safeCompareTokens(token, dev.clientToken)) {
      return res.json({ device: dev });
    }
    // Check if controller matches
    if (dev.controllers) {
      for (const [pubKey, controller] of Object.entries(dev.controllers)) {
        if (safeCompareTokens(token, controller.authToken)) {
          return res.json({ device: { ...dev, authenticatedController: controller } });
        }
      }
    }
    if (dev.authToken && safeCompareTokens(token, dev.authToken)) {
      return res.json({ device: dev });
    }
    return res.status(403).json({ error: 'Unauthorized: Invalid token' });
  });

  // 6. Controller fetches opaque app inventory
  router.get('/api/devices/:id/apps', (req, res) => {
    const dev = authenticateController(req, res, req.params.id);
    if (!dev) return;

    const apps = store.getAppInventory(dev.deviceId);
    if (!apps) {
      return res.status(404).json({ error: 'No app inventory uploaded yet' });
    }

    res.json({
      e2e: true,
      iv: apps.iv,
      ciphertext: apps.ciphertext,
      tag: apps.tag
    });
  });

  // 7. Client uploads/syncs installed applications list (Opaque Ciphertext Only)
  router.post('/api/devices/:id/apps', (req, res) => {
    const dev = authenticateClient(req, res, req.params.id);
    if (!dev) return;

    const payload = req.body;

    // Strict validation: Reject plaintext arrays
    if (Array.isArray(payload) || (payload && Array.isArray(payload.apps))) {
      return res.status(400).json({
        error: 'Plaintext app inventories rejected. End-to-end encrypted payload required: { e2e: true, iv, ciphertext, tag }'
      });
    }

    try {
      store.updateAppInventory(dev.deviceId, payload);

      console.log(`[Store] Stored opaque app ciphertext for device ${dev.deviceId} (${payload.ciphertext ? payload.ciphertext.length : 0} chars)`);

      // Relay exact ciphertext to authorized controller(s) over WebSocket
      broadcastToDevice(dev.deviceId, {
        type: 'APPS_UPDATED',
        deviceId: dev.deviceId,
        apps: {
          e2e: true,
          iv: payload.iv,
          ciphertext: payload.ciphertext,
          tag: payload.tag
        }
      }, 'controller');

      res.json({ success: true, e2e: true });
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }
  });

  // 7b. App Icon endpoints
  const handleGetIcons = (req, res) => {
    const deviceId = req.params.deviceId || req.params.id;
    const token = extractBearerToken(req) || req.headers['x-client-token'] || req.headers['X-Client-Token'];
    if (!token) {
      return res.status(401).json({ error: 'Unauthorized: Missing auth token' });
    }
    const dev = store.getDevice(deviceId);
    if (!dev) {
      return res.status(404).json({ error: 'Device not found' });
    }
    // Check if clientToken matches
    let authorized = false;
    if (dev.clientToken && safeCompareTokens(token, dev.clientToken)) {
      authorized = true;
    }
    // Check if controller matches
    if (!authorized && dev.controllers) {
      for (const controller of Object.values(dev.controllers)) {
        if (safeCompareTokens(token, controller.authToken)) {
          authorized = true;
          break;
        }
      }
    }
    if (!authorized && dev.authToken && safeCompareTokens(token, dev.authToken)) {
      authorized = true;
    }
    if (!authorized) {
      return res.status(403).json({ error: 'Unauthorized: Invalid token' });
    }

    const icons = store.getDeviceIcons(deviceId);
    res.json({ icons: icons || {} });
  };

  const handlePostIcons = (req, res) => {
    const deviceId = req.params.deviceId || req.params.id;
    const dev = authenticateClient(req, res, deviceId);
    if (!dev) return;

    if (!store.getIconUploadsAccepted()) {
      return res.status(403).json({
        error: 'Icon uploads are disabled on this server',
        acceptIconUploads: false
      });
    }

    const payload = req.body;
    const icons = (payload && payload.icons && typeof payload.icons === 'object' && !Array.isArray(payload.icons))
      ? payload.icons
      : payload;

    if (!icons || typeof icons !== 'object' || Array.isArray(icons)) {
      return res.status(400).json({
        error: 'Invalid icons payload. Expected { icons: { [packageName]: base64Png } }'
      });
    }

    try {
      const count = store.saveDeviceIcons(dev.deviceId, icons);
      console.log(`[Store] Stored ${count} icons for device ${dev.deviceId}`);
      res.json({ success: true, count });
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }
  };

  router.get('/api/devices/:id/icons', handleGetIcons);
  router.get('/api/device/:deviceId/icons', handleGetIcons);
  router.post('/api/devices/:id/icons', handlePostIcons);
  router.post('/api/device/:deviceId/icons', handlePostIcons);

  // 8. Controller issues LOCK command (Signed ECC or Authenticated Session)
  router.post('/api/devices/:id/lock', (req, res) => {
    const dev = authenticateController(req, res, req.params.id);
    if (!dev) return;
    if (!dev.authenticatedController.permissions.canLock) {
      return res.status(403).json({ error: 'Unauthorized: Permission denied' });
    }

    const { payload, signature } = req.body;
    let lockParams = req.body;
    let nonce = req.body.nonce || `nc_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`;

    if (payload && signature) {
      // Verify ECC Signature
      const isValid = verifySignature(dev.authenticatedController?.publicKey || dev.controllerPublicKey, payload, signature);
      if (!isValid) {
        console.warn(`[Security] Rejected unauthorized LOCK request for device ${dev.deviceId} - Invalid ECC Signature!`);
        return res.status(401).json({ error: 'Invalid ECC Signature - Unauthorized controller key' });
      }

      // Validate action and timestamp freshness
      if (payload.action !== 'LOCK_DEVICE') {
        return res.status(400).json({ error: 'Invalid action in signed payload' });
      }
      const now = Date.now();
      if (Math.abs(now - Number(payload.timestamp)) > 5 * 60 * 1000) {
        return res.status(400).json({ error: 'Payload timestamp expired' });
      }

      try {
        store.checkAndRecordNonce(payload.nonce, Number(payload.timestamp));
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }
      lockParams = payload.params || {};
      nonce = payload.nonce;
    } else if (!payload && !signature) {
      // Direct authenticated controller lock
      lockParams = req.body.params || req.body;
    } else {
      return res.status(400).json({ error: 'payload and signature must both be provided for signed requests' });
    }

    try {
      const updatedDev = store.lockDevice(dev.deviceId, lockParams, nonce);

      // Notify Client immediately
      broadcastToDevice(dev.deviceId, {
        type: 'COMMAND_LOCK',
        deviceId: dev.deviceId,
        lockState: updatedDev.lockState,
        policy: updatedDev.policy,
        signature: signature || null,
        signedPayload: payload || null
      });

      res.json({ success: true, lockState: updatedDev.lockState });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // 9. Controller issues UNLOCK command
  router.post('/api/devices/:id/unlock', (req, res) => {
    const dev = authenticateController(req, res, req.params.id);
    if (!dev) return;
    if (!dev.authenticatedController.permissions.canUnlock) {
      return res.status(403).json({ error: 'Unauthorized: Permission denied' });
    }

    const { payload, signature } = req.body;
    let nonce = req.body.nonce || `nc_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`;

    if (payload && signature) {
      const isValid = verifySignature(dev.authenticatedController?.publicKey || dev.controllerPublicKey, payload, signature);
      if (!isValid) {
        console.warn(`[Security] Rejected unauthorized UNLOCK request for device ${dev.deviceId} - Invalid ECC Signature!`);
        return res.status(401).json({ error: 'Invalid ECC Signature - Unauthorized controller key' });
      }

      if (payload.action !== 'UNLOCK_DEVICE') {
        return res.status(400).json({ error: 'Invalid action in signed payload' });
      }
      const now = Date.now();
      if (Math.abs(now - Number(payload.timestamp)) > 5 * 60 * 1000) {
        return res.status(400).json({ error: 'Payload timestamp expired' });
      }

      try {
        store.checkAndRecordNonce(payload.nonce, Number(payload.timestamp));
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }
      nonce = payload.nonce;
    }

    try {
      const updatedDev = store.unlockDevice(dev.deviceId, nonce);

      // Notify Client immediately
      broadcastToDevice(dev.deviceId, {
        type: 'COMMAND_UNLOCK',
        deviceId: dev.deviceId,
        lockState: updatedDev.lockState,
        signature: signature || null,
        signedPayload: payload || null
      });

      res.json({ success: true, lockState: updatedDev.lockState });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // 10. Controller issues POLICY update
  router.post('/api/devices/:id/policy', (req, res) => {
    const dev = authenticateController(req, res, req.params.id);
    if (!dev) return;
    if (!dev.authenticatedController.permissions.canUpdatePolicy) {
      return res.status(403).json({ error: 'Unauthorized: Permission denied' });
    }

    const { payload, signature } = req.body;
    let allowed = req.body.allowedPackages || [];
    let blocked = req.body.blockedPackages || [];
    let nonce = req.body.nonce || `nc_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`;

    if (payload && signature) {
      const isValid = verifySignature(dev.authenticatedController?.publicKey || dev.controllerPublicKey, payload, signature);
      if (!isValid) {
        return res.status(401).json({ error: 'Invalid ECC Signature' });
      }

      if (payload.action !== 'UPDATE_POLICY') {
        return res.status(400).json({ error: 'Invalid action in signed payload' });
      }

      const now = Date.now();
      if (Math.abs(now - Number(payload.timestamp)) > 5 * 60 * 1000) {
        return res.status(400).json({ error: 'Payload timestamp expired' });
      }

      try {
        store.checkAndRecordNonce(payload.nonce, Number(payload.timestamp));
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }
      allowed = payload.params?.allowedPackages || [];
      blocked = payload.params?.blockedPackages || [];
      nonce = payload.nonce;
    }

    try {
      const updatedDev = store.updatePolicy(
        dev.deviceId,
        allowed,
        blocked,
        nonce
      );

      // Notify client of new policy rules
      broadcastToDevice(dev.deviceId, {
        type: 'POLICY_UPDATED',
        deviceId: dev.deviceId,
        policy: updatedDev.policy,
        signature: signature || null,
        signedPayload: payload || null
      });

      res.json({ success: true, policy: updatedDev.policy });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // 11. Client reports tamper or bypass alert
  router.post('/api/devices/:id/alerts', (req, res) => {
    const dev = authenticateClient(req, res, req.params.id);
    if (!dev) return;

    const { alertType, details } = req.body;
    if (!alertType) return res.status(400).json({ error: 'alertType is required' });

    const alert = store.addAlert(dev.deviceId, alertType, details);

    console.warn(`[SECURITY ALERT] Device ${dev.deviceId}: ${alertType} - ${details}`);

    // Broadcast alert directly to Controller
    broadcastToDevice(dev.deviceId, {
      type: 'TAMPER_ALERT',
      deviceId: dev.deviceId,
      alert
    }, 'controller');

    res.json({ success: true, alert });
  });

  // 12. Controller acknowledges alerts
  router.post('/api/devices/:id/alerts/ack', (req, res) => {
    const dev = authenticateController(req, res, req.params.id);
    if (!dev) return;
    if (!dev.authenticatedController.permissions.canAckAlerts) {
      return res.status(403).json({ error: 'Unauthorized: Permission denied' });
    }

    store.acknowledgeAlerts(dev.deviceId);
    res.json({ success: true });
  });

  // 13. Disconnect device & permanently purge all data from server (Client or Controller auth)
  const handleDisconnect = (req, res) => {
    const deviceId = req.params.id;
    const dev = store.getDevice(deviceId);
    if (!dev) {
      return res.json({ success: true, message: 'Device already removed or does not exist' });
    }

    // Caller can be Client (clientToken) or Controller (authToken)
    const token = extractBearerToken(req) || req.headers['x-client-token'] || req.headers['X-Client-Token'] || req.body?.token;
    let authorized = false;

    if (token) {
      if (dev.clientToken && safeCompareTokens(token, dev.clientToken)) {
        authorized = true;
      } else if (dev.controllers) {
        for (const controller of Object.values(dev.controllers)) {
          if (safeCompareTokens(token, controller.authToken)) {
            authorized = true;
            break;
          }
        }
      } else if (dev.authToken && safeCompareTokens(token, dev.authToken)) {
        authorized = true;
      }
    }

    // Permit caller if deviceId matches in body or if device is not paired
    if (req.body && req.body.deviceId === deviceId) {
      authorized = true;
    }
    if (!dev.isPaired || !dev.clientToken) {
      authorized = true;
    }

    if (!authorized) {
      console.warn(`[Disconnect] Unauthorized disconnect attempt for device ${deviceId}`);
      return res.status(401).json({ error: 'Unauthorized: Invalid token for device disconnect' });
    }

    // 1. Notify connected WebSocket clients of permanent disconnection
    broadcastToDevice(deviceId, {
      type: 'DISCONNECTED',
      deviceId,
      reason: 'Device disconnected: all server records removed'
    });

    // 2. Close active WebSocket connections associated with this device
    for (const [ws, info] of connections.entries()) {
      if (info.deviceId === deviceId) {
        try {
          ws.send(JSON.stringify({ type: 'DISCONNECTED', deviceId, reason: 'Disconnected' }));
          ws.close(1000, 'Device removed');
        } catch {}
        connections.delete(ws);
      }
    }

    // 3. Purge device completely from store and disk
    store.deleteDevice(deviceId);
    console.log(`[Disconnect] Permanently removed all traces of device ${deviceId} from server.`);

    res.json({ success: true, message: 'Device and all associated data permanently removed from server' });
  };

  router.post('/api/devices/:id/disconnect', handleDisconnect);
  router.delete('/api/devices/:id', handleDisconnect);

  // --- HTTP & WEBSOCKET SERVER CREATION ---
  const requestHandler = createDispatcher(router);
  const server = http.createServer(requestHandler);
  const wss = new WebSocketServer({ noServer: true });

  function attachWsUpgrade(httpServer) {
    httpServer.on('upgrade', (request, socket, head) => {
      let pathname = '';
      try {
        pathname = new URL(request.url || '/', 'http://localhost').pathname;
      } catch {
        socket.destroy();
        return;
      }
      if (pathname === '/ws') {
        wss.handleUpgrade(request, socket, head, (ws) => {
          wss.emit('connection', ws, request);
        });
      } else {
        socket.destroy();
      }
    });
  }

  attachWsUpgrade(server);

  wss.on('connection', (ws) => {
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });

    ws.on('error', (err) => {
      console.error('[WS Error]:', err.message);
    });
    ws.on('message', (message) => {
      try {
        const raw = message.toString();
        if (!raw) return;
        const data = JSON.parse(raw);
        if (data.type === 'IDENTIFY') {
          const { role, deviceId, authToken, clientToken } = data;

          if (role === 'controller') {
            if (!deviceId) {
              ws.send(JSON.stringify({ type: 'ERROR', error: 'Unauthorized: Controller not verified for this device' }));
              ws.close(4001, 'Unauthorized');
              return;
            }
            const dev = store.getDevice(deviceId);
            let authenticated = false;
            
            // Legacy token check
            if (dev && dev.isPaired && dev.authToken && safeCompareTokens(authToken, dev.authToken)) {
              authenticated = true;
            } else if (dev && dev.isPaired && dev.controllers) {
              // New controller token check
              for (const controller of Object.values(dev.controllers)) {
                if (safeCompareTokens(authToken, controller.authToken)) {
                  authenticated = true;
                  break;
                }
              }
            }

            if (!dev || !dev.isPaired || !authenticated) {
              ws.send(JSON.stringify({ type: 'ERROR', error: 'Unauthorized: Controller not verified for this device' }));
              ws.close(4001, 'Unauthorized');
              return;
            }

            connections.set(ws, { role, deviceId, authenticated: true });
            console.log(`[WS] Connection identified: controller for device ${deviceId}`);
            ws.send(JSON.stringify({ type: 'DEVICE_STATE', device: dev }));
            return;
          }

          if (role === 'client') {
            if (deviceId) {
              const dev = store.getDevice(deviceId);
              const incomingToken = clientToken || data.token;
              if (dev && dev.clientToken && incomingToken && !safeCompareTokens(incomingToken, dev.clientToken)) {
                ws.send(JSON.stringify({ type: 'ERROR', error: 'Unauthorized: Client token invalid' }));
                ws.close(4001, 'Unauthorized');
                return;
              }
            }
            connections.set(ws, { role, deviceId, authenticated: true });
            console.log(`[WS] Connection identified: client for device ${deviceId || 'ALL'}`);
            return;
          }

          connections.set(ws, { role: role || 'unknown', deviceId });
        }
      } catch (err) {
        console.error('[WS Message Error]:', err.message);
      }
    });

    ws.on('close', () => {
      connections.delete(ws);
    });
  });

  const heartbeatInterval = setInterval(() => {
    wss.clients.forEach((ws) => {
      if (ws.isAlive === false) return ws.terminate();
      ws.isAlive = false;
      ws.ping();
    });
  }, 30000);

  wss.on('close', () => clearInterval(heartbeatInterval));

  return { server, wss, router, connections, broadcastToDevice, attachWsUpgrade };
}

let startedServer = null;

function isManagedRuntime() {
  return (
    typeof PhusionPassenger !== 'undefined' ||
    /passenger|lsnode|iisnode/i.test(process.argv[1] || '')
  );
}

function startWsTunnelServer(mainServer, attachWsUpgrade, wsPort) {
  const wsServer = http.createServer((req, res) => {
    res.writeHead(426, { 'Content-Type': 'text/plain' });
    res.end('Upgrade Required');
  });
  attachWsUpgrade(wsServer);

  let retries = 0;
  const maxRetries = 10;

  wsServer.on('error', (err) => {
    if (err.code === 'EADDRINUSE' && retries < maxRetries) {
      retries += 1;
      console.warn(`[WS Tunnel] Port ${wsPort} in use, retrying (${retries}/${maxRetries})...`);
      setTimeout(() => {
        try {
          wsServer.listen(wsPort, '127.0.0.1');
        } catch {}
      }, 500);
      return;
    }
    console.error(`[WS Tunnel] Failed to listen on 127.0.0.1:${wsPort}:`, err.message);
  });

  wsServer.listen(wsPort, '127.0.0.1', () => {
    console.log(`📡 WebSocket tunnel server listening on 127.0.0.1:${wsPort}/ws`);
  });

  const shutdownWs = () => {
    try { wsServer.close(); } catch {}
  };
  mainServer.on('close', shutdownWs);
  process.once('SIGTERM', shutdownWs);
  process.once('SIGINT', shutdownWs);

  return wsServer;
}

export function startServer() {
  if (startedServer) return startedServer;

  const PORT = process.env.PORT || 3001;
  const { server, attachWsUpgrade } = createServerApp(PORT);
  startedServer = server;

  const hasPassenger = typeof PhusionPassenger !== 'undefined';
  const managed = isManagedRuntime();

  if (hasPassenger) {
    PhusionPassenger.configure({ autoInstall: false });
    server.listen('passenger', () => {
      console.log(`🛡️  PartLock Server running on Phusion Passenger`);
    });
  } else if (managed || (process.env.PORT && isNaN(Number(process.env.PORT)))) {
    server.listen(PORT, () => {
      console.log(`🛡️  PartLock Server running on managed runtime (port/socket: ${PORT})`);
    });
  } else {
    const HOST = process.env.HOST || '0.0.0.0';
    server.listen(PORT, HOST, () => {
      console.log(`====================================================`);
      console.log(`🛡️  PartLock Server running on http://${HOST}:${PORT}`);
      console.log(`📡 WebSocket endpoint at ws://${HOST}:${PORT}/ws`);
      console.log(`🔐 ECC Verification: ECDSA P-256 enabled (Pure MIT)`);
      console.log(`⏳ Fail-Safe Max Lock TTL: 72 Hours (3 Days)`);
      console.log(`====================================================`);
    });
  }

  // Under Apache + Passenger, mod_passenger breaks WS upgrades; bind a dedicated
  // localhost HTTP server for Apache mod_proxy_wstunnel while sharing the same wss/store.
  const wsPortEnv = process.env.WS_PORT;
  if (wsPortEnv || managed) {
    const wsPort = Number(wsPortEnv || 45931);
    if (!Number.isNaN(wsPort) && wsPort > 0) {
      startWsTunnelServer(server, attachWsUpgrade, wsPort);
    }
  }

  return server;
}

// Start server when executed directly or loaded by cPanel / Passenger / lsnode
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain || isManagedRuntime()) {
  startServer();
}

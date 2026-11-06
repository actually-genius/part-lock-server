import express from 'express';
import http from 'http';
import { WebSocketServer, WebSocket } from 'ws';
import cors from 'cors';
import { store } from './store.js';
import { verifySignature } from './crypto/ecc.js';

const app = express();
const PORT = process.env.PORT || 3001;
const HOST = process.env.HOST || '0.0.0.0';

app.use(cors());
app.use(express.json({ limit: '10mb' }));

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

// Track active WebSocket connections
// Map: ws -> { role: 'controller' | 'client', deviceId: string }
const connections = new Map();

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (message) => {
    try {
      const data = JSON.parse(message.toString());
      if (data.type === 'IDENTIFY') {
        const { role, deviceId } = data;
        connections.set(ws, { role, deviceId });
        console.log(`[WS] Connection identified: ${role} for device ${deviceId || 'ALL'}`);

        // Send current state immediately
        if (deviceId) {
          const dev = store.getDevice(deviceId);
          if (dev) {
            ws.send(JSON.stringify({ type: 'DEVICE_STATE', device: dev }));
          }
        }
      }
    } catch (err) {
      console.error('[WS Message Error]:', err.message);
    }
  });

  ws.on('close', () => {
    connections.delete(ws);
  });
});

// Periodic ping/pong heartbeat to keep connections alive through mobile sleep
const interval = setInterval(() => {
  wss.clients.forEach((ws) => {
    if (ws.isAlive === false) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

wss.on('close', () => clearInterval(interval));

// Broadcast message to specific device / controller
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

// ---------------- REST API ROUTES ----------------

// 1. Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: Date.now() });
});

// 2. Client initiates pairing
app.post('/api/pair/init', (req, res) => {
  const { deviceId, deviceName } = req.body;
  if (!deviceId) {
    return res.status(400).json({ error: 'deviceId is required' });
  }
  const code = store.createPairingCode(deviceId, deviceName);
  res.json({ pairingCode: code, deviceId });
});

// 3. Controller completes pairing using 6-digit code and Controller Public Key
app.post('/api/pair/confirm', (req, res) => {
  const { pairingCode, controllerPublicKey } = req.body;
  if (!pairingCode || !controllerPublicKey) {
    return res.status(400).json({ error: 'pairingCode and controllerPublicKey are required' });
  }

  const dev = store.pairWithCode(pairingCode, controllerPublicKey);
  if (!dev) {
    return res.status(404).json({ error: 'Invalid or expired pairing code' });
  }

  // Notify client over WS that pairing is complete
  broadcastToDevice(dev.deviceId, {
    type: 'PAIRING_SUCCESS',
    controllerPublicKey: dev.controllerPublicKey,
    deviceId: dev.deviceId
  });

  res.json({ success: true, device: dev });
});

// 4. List all paired devices
app.get('/api/devices', (req, res) => {
  const devices = store.listDevices();
  res.json({ devices });
});

// 5. Get specific device details
app.get('/api/devices/:id', (req, res) => {
  const dev = store.getDevice(req.params.id);
  if (!dev) return res.status(404).json({ error: 'Device not found' });
  res.json({ device: dev });
});

// 6. Client uploads/syncs installed applications list
app.post('/api/devices/:id/apps', (req, res) => {
  const { apps } = req.body;
  if (!Array.isArray(apps)) {
    return res.status(400).json({ error: 'apps must be an array' });
  }
  const updated = store.updateAppInventory(req.params.id, apps);
  if (!updated) return res.status(404).json({ error: 'Device not found' });

  // Broadcast updated apps to controller
  broadcastToDevice(req.params.id, {
    type: 'APPS_UPDATED',
    deviceId: req.params.id,
    apps
  }, 'controller');

  res.json({ success: true, count: apps.length });
});

// 7. Controller issues ECC-Signed LOCK command
app.post('/api/devices/:id/lock', (req, res) => {
  const { payload, signature } = req.body;
  const dev = store.getDevice(req.params.id);
  if (!dev) return res.status(404).json({ error: 'Device not found' });

  if (!dev.controllerPublicKey) {
    return res.status(400).json({ error: 'Device has not been paired with a controller key' });
  }

  // 1. Verify ECC Signature
  const isValid = verifySignature(dev.controllerPublicKey, payload, signature);
  if (!isValid) {
    console.warn(`[Security] Rejected unauthorized LOCK request for device ${dev.deviceId} - Invalid ECC Signature!`);
    return res.status(401).json({ error: 'Invalid ECC Signature - Unauthorized controller key' });
  }

  // 2. Validate action and timestamp freshness (within 5 minutes)
  if (payload.action !== 'LOCK_DEVICE') {
    return res.status(400).json({ error: 'Invalid action in signed payload' });
  }
  const now = Date.now();
  if (Math.abs(now - payload.timestamp) > 5 * 60 * 1000) {
    return res.status(400).json({ error: 'Payload timestamp expired' });
  }

  try {
    const updatedDev = store.lockDevice(dev.deviceId, payload.params || {}, payload.nonce);

    // 3. Notify Client immediately
    broadcastToDevice(dev.deviceId, {
      type: 'COMMAND_LOCK',
      deviceId: dev.deviceId,
      lockState: updatedDev.lockState,
      policy: updatedDev.policy,
      signature,
      signedPayload: payload
    });

    res.json({ success: true, lockState: updatedDev.lockState });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// 8. Controller issues ECC-Signed UNLOCK command
app.post('/api/devices/:id/unlock', (req, res) => {
  const { payload, signature } = req.body;
  const dev = store.getDevice(req.params.id);
  if (!dev) return res.status(404).json({ error: 'Device not found' });

  // 1. Verify ECC Signature
  const isValid = verifySignature(dev.controllerPublicKey, payload, signature);
  if (!isValid) {
    console.warn(`[Security] Rejected unauthorized UNLOCK request for device ${dev.deviceId} - Invalid ECC Signature!`);
    return res.status(401).json({ error: 'Invalid ECC Signature - Unauthorized controller key' });
  }

  if (payload.action !== 'UNLOCK_DEVICE') {
    return res.status(400).json({ error: 'Invalid action in signed payload' });
  }
  const now = Date.now();
  if (Math.abs(now - payload.timestamp) > 5 * 60 * 1000) {
    return res.status(400).json({ error: 'Payload timestamp expired' });
  }

  try {
    const updatedDev = store.unlockDevice(dev.deviceId, payload.nonce);

    // 2. Notify Client immediately
    broadcastToDevice(dev.deviceId, {
      type: 'COMMAND_UNLOCK',
      deviceId: dev.deviceId,
      lockState: updatedDev.lockState,
      signature,
      signedPayload: payload
    });

    res.json({ success: true, lockState: updatedDev.lockState });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// 9. Controller issues ECC-Signed POLICY update (allow/block app list)
app.post('/api/devices/:id/policy', (req, res) => {
  const { payload, signature } = req.body;
  const dev = store.getDevice(req.params.id);
  if (!dev) return res.status(404).json({ error: 'Device not found' });

  const isValid = verifySignature(dev.controllerPublicKey, payload, signature);
  if (!isValid) {
    return res.status(401).json({ error: 'Invalid ECC Signature' });
  }

  if (payload.action !== 'UPDATE_POLICY') {
    return res.status(400).json({ error: 'Invalid action in signed payload' });
  }

  try {
    const updatedDev = store.updatePolicy(
      dev.deviceId,
      payload.params.allowedPackages || [],
      payload.params.blockedPackages || [],
      payload.nonce
    );

    // Notify client of new policy rules
    broadcastToDevice(dev.deviceId, {
      type: 'POLICY_UPDATED',
      deviceId: dev.deviceId,
      policy: updatedDev.policy,
      signature,
      signedPayload: payload
    });

    res.json({ success: true, policy: updatedDev.policy });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// 10. Client reports tamper or bypass alert
app.post('/api/devices/:id/alerts', (req, res) => {
  const { alertType, details } = req.body;
  if (!alertType) return res.status(400).json({ error: 'alertType is required' });

  const alert = store.addAlert(req.params.id, alertType, details);
  if (!alert) return res.status(404).json({ error: 'Device not found' });

  console.warn(`[SECURITY ALERT] Device ${req.params.id}: ${alertType} - ${details}`);

  // Broadcast alert directly to Controller
  broadcastToDevice(req.params.id, {
    type: 'TAMPER_ALERT',
    deviceId: req.params.id,
    alert
  }, 'controller');

  res.json({ success: true, alert });
});

// 11. Controller acknowledges alerts
app.post('/api/devices/:id/alerts/ack', (req, res) => {
  store.acknowledgeAlerts(req.params.id);
  res.json({ success: true });
});

// Start Server (supports both Phusion Passenger UNIX sockets and standard TCP ports)
if (process.env.PORT) {
  server.listen(process.env.PORT, () => {
    console.log(`🛡️  PartLock Server running on port/socket: ${process.env.PORT}`);
  });
} else {
  server.listen(PORT, HOST, () => {
    console.log(`====================================================`);
    console.log(`🛡️  PartLock Server running on http://${HOST}:${PORT}`);
    console.log(`📡 WebSocket endpoint at ws://${HOST}:${PORT}/ws`);
    console.log(`🔐 ECC Verification: ECDSA P-256 enabled`);
    console.log(`⏳ Fail-Safe Max Lock TTL: 72 Hours (3 Days)`);
    console.log(`====================================================`);
  });
}

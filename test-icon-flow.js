import http from 'http';
import { createServerApp } from './server.js';
import { store } from './store.js';

console.log('--- 🧪 STARTING APP ICON PIPELINE INTEGRATION TEST ---');

const { server, wss } = createServerApp(0);

function request(options, body = null) {
  return new Promise((resolve, reject) => {
    const reqOptions = {
      host: '127.0.0.1',
      ...options
    };
    const req = http.request(reqOptions, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        let json = null;
        try {
          json = JSON.parse(data);
        } catch (e) {
          json = data;
        }
        resolve({ status: res.statusCode, headers: res.headers, body: json });
      });
    });
    req.on('error', reject);
    if (body) {
      const dataStr = typeof body === 'string' ? body : JSON.stringify(body);
      req.setHeader('Content-Type', 'application/json');
      req.setHeader('Content-Length', Buffer.byteLength(dataStr));
      req.write(dataStr);
    }
    req.end();
  });
}

server.listen(0, '127.0.0.1', async () => {
  const port = server.address().port;
  console.log(`Test server running on port ${port}`);

  try {
    // 1. Test GET /api/config
    let res = await request({ port, path: '/api/config', method: 'GET' });
    if (res.status !== 200 || typeof res.body.acceptIconUploads !== 'boolean') {
      throw new Error(`GET /api/config failed: ${JSON.stringify(res.body)}`);
    }
    console.log(`✅ 1. GET /api/config returned acceptIconUploads: ${res.body.acceptIconUploads}`);

    // 2. Setup test device & tokens
    const testDeviceId = 'icon_test_dev_' + Date.now();
    const { pairingCode, clientToken } = store.createPairingCode(testDeviceId, 'Test Phone');
    const controllerPubKey = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestControllerKey' + Math.random().toString(36).substr(2, 8);
    const pairedDev = store.pairWithCode(pairingCode, controllerPubKey);
    const controllerAuthToken = pairedDev.controllers[controllerPubKey].authToken;
    console.log(`✅ 2. Device paired: ${testDeviceId}, clientToken=${clientToken.substr(0, 8)}..., controllerToken=${controllerAuthToken.substr(0, 8)}...`);

    // 3. Ensure acceptIconUploads = true
    res = await request({ port, path: '/api/config', method: 'POST' }, { acceptIconUploads: true });
    if (res.status !== 200 || res.body.acceptIconUploads !== true) {
      throw new Error('Failed to set acceptIconUploads to true');
    }
    console.log('✅ 3. Server config acceptIconUploads confirmed true');

    // 4. Client uploads icons
    const sampleIcons = {
      'com.example.chat': 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
      'com.example.game': 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=='
    };

    res = await request({
      port,
      path: `/api/devices/${testDeviceId}/icons`,
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${clientToken}`
      }
    }, { icons: sampleIcons });

    if (res.status !== 200 || !res.body.success || res.body.count !== 2) {
      throw new Error(`Client icon upload failed: ${JSON.stringify(res.body)}`);
    }
    console.log(`✅ 4. Client successfully uploaded ${res.body.count} icons via /api/devices/:id/icons`);

    // 4b. Also test alias path /api/device/:deviceId/icons
    res = await request({
      port,
      path: `/api/device/${testDeviceId}/icons`,
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${clientToken}`
      }
    }, { icons: { 'com.example.alias': 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8/5+hHgAHggJ/PchI7wAAAABJRU5ErkJggg==' } });

    if (res.status !== 200 || !res.body.success || res.body.count !== 1) {
      throw new Error(`Alias client icon upload failed: ${JSON.stringify(res.body)}`);
    }
    console.log('✅ 4b. Alias path /api/device/:deviceId/icons accepted icon upload');

    // 5. Controller retrieves icons via /api/devices/:id/icons
    res = await request({
      port,
      path: `/api/devices/${testDeviceId}/icons`,
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${controllerAuthToken}`
      }
    });

    if (res.status !== 200 || !res.body.icons || !res.body.icons['com.example.chat'] || !res.body.icons['com.example.alias']) {
      throw new Error(`Controller icon retrieval failed: ${JSON.stringify(res.body)}`);
    }
    console.log(`✅ 5. Controller retrieved cached icons successfully (${Object.keys(res.body.icons).length} icons)`);

    // 6. Test server disables acceptIconUploads
    res = await request({ port, path: '/api/config', method: 'POST' }, { acceptIconUploads: false });
    if (res.status !== 200 || res.body.acceptIconUploads !== false) {
      throw new Error('Failed to set acceptIconUploads to false');
    }
    console.log('✅ 6. Server disabled acceptIconUploads (acceptIconUploads: false)');

    // 7. Client attempt to upload icons when server disabled must return 403
    res = await request({
      port,
      path: `/api/devices/${testDeviceId}/icons`,
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${clientToken}`
      }
    }, { icons: sampleIcons });

    if (res.status !== 403 || res.body.acceptIconUploads !== false) {
      throw new Error(`Expected 403 when acceptIconUploads=false, got ${res.status}: ${JSON.stringify(res.body)}`);
    }
    console.log('✅ 7. Server rejected icon upload with 403 when acceptIconUploads=false');

    // 8. Verify app sync still succeeds when icon upload is disabled (disabling uploads must not break sync!)
    const encryptedApps = {
      e2e: true,
      iv: Buffer.from('123456789012').toString('base64'),
      ciphertext: Buffer.from('encrypted_app_data_here').toString('base64'),
      tag: Buffer.from('1234567890123456').toString('base64')
    };

    res = await request({
      port,
      path: `/api/devices/${testDeviceId}/apps`,
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${clientToken}`
      }
    }, encryptedApps);

    if (res.status !== 200 || !res.body.success) {
      throw new Error(`App sync failed when icons disabled: ${JSON.stringify(res.body)}`);
    }
    console.log('✅ 8. App synchronization succeeded perfectly with 200 OK while icon uploads are disabled!');

    // 9. Unauthorized checks
    res = await request({
      port,
      path: `/api/devices/${testDeviceId}/icons`,
      method: 'POST'
    }, { icons: sampleIcons });
    if (res.status !== 401) {
      throw new Error(`Expected 401 for missing token, got ${res.status}`);
    }

    res = await request({
      port,
      path: `/api/devices/${testDeviceId}/icons`,
      method: 'GET'
    });
    if (res.status !== 401) {
      throw new Error(`Expected 401 for GET without token, got ${res.status}`);
    }
    console.log('✅ 9. Security & authentication enforcement verified (401 on missing auth)');

    // 10. Restore acceptIconUploads to true
    await request({ port, path: '/api/config', method: 'POST' }, { acceptIconUploads: true });
    console.log('✅ 10. Restored default acceptIconUploads to true');

    // Clean up
    store.deleteDevice(testDeviceId);

    console.log('\n🎉 ALL APP ICON PIPELINE SERVER TESTS PASSED SUCCESSFULLY! 🎉');
  } catch (err) {
    console.error('❌ Test failed:', err);
    process.exit(1);
  } finally {
    wss.close();
    server.close();
  }
});

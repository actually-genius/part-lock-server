import crypto from 'crypto';
import { store } from './store.js';
import { verifySignature, canonicalizePayload } from './crypto/ecc.js';

console.log('--- 🧪 STARTING PARTLOCK ECC INTEGRATION TEST ---');

// 1. Simulate Controller generating ECDSA P-256 Keypair
const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

const pubKeyBase64 = publicKey
  .replace('-----BEGIN PUBLIC KEY-----', '')
  .replace('-----END PUBLIC KEY-----', '')
  .replace(/\n|\r/g, '')
  .trim();

console.log('✅ 1. Generated Controller ECC P-256 Key Pair');
console.log('   Public Key Base64:', pubKeyBase64.substring(0, 40) + '...');

// 2. Client registers pairing code
const testDeviceId = 'xiaomi_13_pro_partner';
const pin = store.createPairingCode(testDeviceId, 'Xiaomi 13 Pro');
console.log(`✅ 2. Client generated 6-digit PIN: ${pin}`);

// 3. Controller completes pairing
const pairedDev = store.pairWithCode(pin, pubKeyBase64);
if (!pairedDev || pairedDev.controllerPublicKey !== pubKeyBase64) {
  throw new Error('Pairing verification failed');
}
console.log('✅ 3. Controller confirmed pairing with ECC Public Key');

// 4. Client uploads scanned apps
const sampleApps = [
  { packageName: 'com.instagram.android', label: 'Instagram', isSystemApp: false, category: 'Social' },
  { packageName: 'com.zhiliaoapp.musically', label: 'TikTok', isSystemApp: false, category: 'Social' },
  { packageName: 'com.android.calculator2', label: 'Calculator', isSystemApp: true, category: 'Productivity' },
  { packageName: 'com.google.android.apps.docs', label: 'Google Docs', isSystemApp: false, category: 'Productivity' },
  { packageName: 'com.android.phone', label: 'Phone', isSystemApp: true, category: 'Communication' }
];
store.updateAppInventory(testDeviceId, sampleApps);
console.log(`✅ 4. Synced ${sampleApps.length} installed apps from partner device`);

// 5. Controller cryptographically signs a LOCK command
const now = Date.now();
const nonce = 'nc_test_' + Math.random().toString(36).substr(2, 8);
const lockPayload = {
  action: 'LOCK_DEVICE',
  deviceId: testDeviceId,
  nonce,
  timestamp: now,
  params: {
    allowedPackages: ['com.android.calculator2', 'com.google.android.apps.docs', 'com.android.phone'],
    blockedPackages: ['com.instagram.android', 'com.zhiliaoapp.musically'],
    expiresAt: now + (4 * 3600 * 1000), // 4 hours
    reason: 'Final Exams Revision'
  }
};

const canonical = canonicalizePayload(lockPayload);
const signer = crypto.createSign('SHA256');
signer.update(canonical);
signer.end();
const signatureBase64 = signer.sign(privateKey, 'base64');

console.log('✅ 5. Controller cryptographically signed LOCK_DEVICE payload');
console.log('   Signature Base64:', signatureBase64.substring(0, 40) + '...');

// 6. Verify signature against stored controller public key
const isSigValid = verifySignature(pairedDev.controllerPublicKey, lockPayload, signatureBase64);
if (!isSigValid) throw new Error('ECC Signature verification rejected a valid controller signature!');
console.log('✅ 6. Server verified Controller ECDSA signature against pinned public key');

// 7. Apply Lock
const lockedDev = store.lockDevice(testDeviceId, lockPayload.params, nonce);
if (!lockedDev.lockState.isLocked) throw new Error('Device state failed to lock');
console.log(`✅ 7. Device locked! Active until: ${new Date(lockedDev.lockState.expiresAt).toLocaleTimeString()}`);

// 8. Test 3-Day Fail-Safe Cap
const excessiveTime = now + (10 * 24 * 3600 * 1000); // 10 days
const cappedDev = store.lockDevice(testDeviceId, { expiresAt: excessiveTime }, 'nc_cap_test');
const maxAllowedExpiry = now + (3 * 24 * 3600 * 1000) + 1000;
if (cappedDev.lockState.expiresAt > maxAllowedExpiry) {
  throw new Error('Fail-safe failed: lock allowed to exceed 3 days!');
}
console.log('✅ 8. 3-Day Fail-Safe verified: Server strictly capped 10-day lock to 72 hours max');

// 9. Tamper Alert Simulation
const alert = store.addAlert(testDeviceId, 'OVERLAY_PERMISSION_REVOKED', 'Partner revoked overlay permission');
if (!alert || alert.alertType !== 'OVERLAY_PERMISSION_REVOKED') throw new Error('Alert recording failed');
console.log('✅ 9. Tamper alert successfully logged and routed to Controller stream');

// 10. Controller signs UNLOCK command
const unlockNonce = 'nc_unlock_' + Math.random().toString(36).substr(2, 8);
const unlockPayload = {
  action: 'UNLOCK_DEVICE',
  deviceId: testDeviceId,
  nonce: unlockNonce,
  timestamp: Date.now()
};

const unlockCanonical = canonicalizePayload(unlockPayload);
const unlockSigner = crypto.createSign('SHA256');
unlockSigner.update(unlockCanonical);
unlockSigner.end();
const unlockSignature = unlockSigner.sign(privateKey, 'base64');

const isUnlockValid = verifySignature(pairedDev.controllerPublicKey, unlockPayload, unlockSignature);
if (!isUnlockValid) throw new Error('Unlock signature verification failed');

const unlockedDev = store.unlockDevice(testDeviceId, unlockNonce);
if (unlockedDev.lockState.isLocked) throw new Error('Device failed to unlock');
console.log('✅ 10. Controller ECC signature verified -> Device successfully UNLOCKED!');

console.log('\n🎉 ALL CRYPTOGRAPHIC & STATE TESTS PASSED SUCCESSFULLY! 🎉');

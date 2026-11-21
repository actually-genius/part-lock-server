import crypto from 'crypto';

/**
 * Validates whether a given base64 or PEM string is a valid EC public key.
 */
export function isValidEcPublicKey(pubKeyBase64) {
  try {
    if (!pubKeyBase64 || typeof pubKeyBase64 !== 'string') return false;
    const pem = formatPublicKeyPem(pubKeyBase64);
    const key = crypto.createPublicKey(pem);
    return key.asymmetricKeyType === 'ec';
  } catch {
    return false;
  }
}

/**
 * Normalizes an ECC P-256 public key from raw hex/base64 to PEM format if needed.
 */
export function formatPublicKeyPem(pubKeyBase64) {
  if (pubKeyBase64.includes('-----BEGIN PUBLIC KEY-----')) {
    return pubKeyBase64;
  }
  // Convert standard base64 SPKI
  return `-----BEGIN PUBLIC KEY-----\n${pubKeyBase64}\n-----END PUBLIC KEY-----`;
}

/**
 * Creates a canonical string from an object so both client, server, and controller
 * hash the exact same byte sequence.
 */
export function canonicalizePayload(payload) {
  if (typeof payload !== 'object' || payload === null) {
    return JSON.stringify(payload);
  }
  const keys = Object.keys(payload).sort();
  const sortedObj = {};
  for (const k of keys) {
    if (k === 'signature') continue; // exclude signature itself
    sortedObj[k] = payload[k];
  }
  return JSON.stringify(sortedObj);
}

/**
 * Verifies an ECDSA P-256 signature using SHA-256.
 * @param {string} pubKeyBase64 - Base64 encoded SPKI public key
 * @param {object|string} payload - Payload object or canonical string
 * @param {string} signatureBase64 - Base64 signature (IEEE P1363 or DER format)
 * @returns {boolean}
 */
export function verifySignature(pubKeyBase64, payload, signatureBase64) {
  try {
    const pem = formatPublicKeyPem(pubKeyBase64);
    const data = typeof payload === 'string' ? payload : canonicalizePayload(payload);
    
    // In Node crypto, verify accepts both DER and IEEE P1363 formats
    const verifier = crypto.createVerify('SHA256');
    verifier.update(data);
    verifier.end();

    const sigBuffer = Buffer.from(signatureBase64, 'base64');

    // First try standard DER
    try {
      const isValid = verifier.verify(pem, sigBuffer);
      if (isValid) return true;
    } catch {
      // If DER format parsing fails, try converting from raw IEEE P1363 (64 bytes: r + s) to DER
    }

    // Convert 64-byte raw P1363 (Web Crypto format) to ASN.1 DER if length is 64
    if (sigBuffer.length === 64) {
      const derSig = rawP1363ToDer(sigBuffer);
      const verifier2 = crypto.createVerify('SHA256');
      verifier2.update(data);
      verifier2.end();
      return verifier2.verify(pem, derSig);
    }

    return false;
  } catch (err) {
    console.error('[ECC Verify Error]:', err.message);
    return false;
  }
}

/**
 * Converts a 64-byte raw WebCrypto signature (r || s) to ASN.1 DER encoding.
 */
function rawP1363ToDer(rawSig) {
  let r = rawSig.subarray(0, 32);
  let s = rawSig.subarray(32, 64);

  // Remove leading zeros but leave one if high bit is set
  while (r.length > 1 && r[0] === 0 && (r[1] & 0x80) === 0) r = r.subarray(1);
  if (r[0] & 0x80) r = Buffer.concat([Buffer.from([0x00]), r]);

  while (s.length > 1 && s[0] === 0 && (s[1] & 0x80) === 0) s = s.subarray(1);
  if (s[0] & 0x80) s = Buffer.concat([Buffer.from([0x00]), s]);

  const rTag = Buffer.from([0x02, r.length]);
  const sTag = Buffer.from([0x02, s.length]);
  const seqBody = Buffer.concat([rTag, r, sTag, s]);
  const seqHeader = Buffer.from([0x30, seqBody.length]);

  return Buffer.concat([seqHeader, seqBody]);
}

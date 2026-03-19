const nacl = require('tweetnacl');
const { encodeBase64, decodeBase64, encodeUTF8, decodeUTF8 } = require('tweetnacl-util');

function generateKeyPair() {
  const keyPair = nacl.sign.keyPair();
  return {
    publicKey: encodeBase64(keyPair.publicKey),
    secretKey: encodeBase64(keyPair.secretKey),
  };
}

function signPayload(payload, secretKeyBase64) {
  const message = decodeUTF8(JSON.stringify(payload));
  const secretKey = decodeBase64(secretKeyBase64);
  const signature = nacl.sign.detached(message, secretKey);
  return encodeBase64(signature);
}

function verifySignature(payload, signatureBase64, publicKeyBase64) {
  const message = decodeUTF8(JSON.stringify(payload));
  const signature = decodeBase64(signatureBase64);
  const publicKey = decodeBase64(publicKeyBase64);
  return nacl.sign.detached.verify(message, signature, publicKey);
}

module.exports = { generateKeyPair, signPayload, verifySignature };

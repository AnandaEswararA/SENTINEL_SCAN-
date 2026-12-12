const crypto = require('crypto');

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let temp = len;
  while (temp > 0) {
    bytes.unshift(temp & 0xff);
    temp >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), encodeLength(content.length), content]);
}

function derSequence(items) {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items) {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(bufOrNum) {
  let buf = typeof bufOrNum === 'number'
    ? Buffer.from(bufOrNum === 0 ? [0] : bufOrNum.toString(16).padStart(bufOrNum.toString(16).length + (bufOrNum.toString(16).length % 2), '0'), 'hex')
    : Buffer.from(bufOrNum);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derOctetString(buf) {
  return derTag(0x04, buf);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const bytes = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const encoded = [val & 0x7f];
    while (val >= 0x80) {
      val >>>= 7;
      encoded.unshift((val & 0x7f) | 0x80);
    }
    bytes.push(...encoded);
  }
  return derTag(0x06, Buffer.from(bytes));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function buildName(cn, org = 'SecurePage Test CA') {
  const rdn = (oid, val) => derSet([derSequence([derOid(oid), derUtf8(val)])]);
  return derSequence([
    rdn('2.5.4.10', org),
    rdn('2.5.4.3', cn),
  ]);
}

function buildSanExtension(dnsNames = [], ips = []) {
  const entries = [];
  for (const d of dnsNames) {
    entries.push(derTag(0x82, Buffer.from(d, 'ascii')));
  }
  for (const ip of ips) {
    const parts = ip.split('.').map(Number);
    entries.push(derTag(0x87, Buffer.from(parts)));
  }
  const sanValue = derSequence(entries);
  return derSequence([
    derOid('2.5.29.17'), // subjectAltName
    derOctetString(sanValue),
  ]);
}

/**
 * Generates a real RSA 2048 X.509 v3 PEM certificate and private key in pure Node.js.
 */
function createTestCertificate({
  commonName = 'localhost',
  dnsNames = ['localhost'],
  ips = ['127.0.0.1'],
  notBefore = new Date(Date.now() - 86400000),
  notAfter = new Date(Date.now() + 90 * 86400000),
  issuerName = 'SecurePage Test CA',
} = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const sha256WithRsaAlg = derSequence([
    derOid('1.2.840.113549.1.1.11'),
    derTag(0x05, Buffer.alloc(0)),
  ]);

  const basicConstraintsExt = derSequence([
    derOid('2.5.29.19'),
    derTag(0x01, Buffer.from([0xff])), // critical: true
    derOctetString(derSequence([derTag(0x01, Buffer.from([0xff]))])), // cA: true
  ]);

  const extensions = derTag(
    0xa3,
    derSequence([basicConstraintsExt, buildSanExtension(dnsNames, ips)])
  );

  const tbsCertificate = derSequence([
    derTag(0xa0, derInteger(2)), // v3
    derInteger(crypto.randomBytes(8)),
    sha256WithRsaAlg,
    buildName(commonName, issuerName),
    derSequence([derUtcTime(notBefore), derUtcTime(notAfter)]),
    buildName(commonName, issuerName),
    publicKey,
    extensions,
  ]);

  const signer = crypto.createSign('RSA-SHA256');
  signer.update(tbsCertificate);
  const signature = signer.sign(privateKey);

  const certDer = derSequence([
    tbsCertificate,
    sha256WithRsaAlg,
    derBitString(signature),
  ]);

  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;

  return { cert: certPem, key: privateKey };
}

module.exports = { createTestCertificate };

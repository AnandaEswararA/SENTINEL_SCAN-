const tls = require('tls');
const net = require('net');

function formatDistinguishedName(dn) {
  if (!dn || typeof dn !== 'object') return 'Unknown';
  const parts = [];
  if (dn.CN) parts.push(dn.CN);
  if (dn.O && dn.O !== dn.CN) parts.push(dn.O);
  if (dn.C) parts.push(dn.C);
  return parts.length ? parts.join(', ') : 'Unknown';
}

/**
 * Module A: SSL/TLS Security Analyzer
 * Performs live TLS handshake and certificate verification without suppressing public certificate errors.
 */
async function analyzeSslTls(validatedTarget, options = {}) {
  const { timeoutMs = 8000, ca, signal } = options;
  const { hostname, port, protocol, resolvedIp } = validatedTarget;

  if (protocol !== 'https:') {
    const findings = [
      {
        id: 'ssl-no-https',
        category: 'SSL/TLS',
        title: 'HTTPS is not enabled on the analyzed URL',
        severity: 'Critical',
        description: 'The target URL uses unencrypted HTTP rather than HTTPS.',
        whyItMatters: 'Data transmitted over plain HTTP can be intercepted or modified in transit by attackers on the network.',
        recommendation: 'Enable TLS/HTTPS with a valid certificate from a trusted Certificate Authority, redirect all HTTP traffic to HTTPS, and enable HSTS.',
        technicalDetails: `Protocol: ${protocol}, Host: ${hostname}:${port}`,
      },
    ];

    return {
      httpsEnabled: false,
      certificateValid: false,
      hostnameMatched: false,
      status: 'HTTPS Disabled',
      certificate: null,
      protocolVersion: null,
      cipher: null,
      authorizationError: 'NO_TLS',
      recommendations: [findings[0].recommendation],
      findings,
    };
  }

  return new Promise((resolve) => {
    if (signal && signal.aborted) {
      return resolve({
        httpsEnabled: true,
        certificateValid: false,
        hostnameMatched: false,
        status: 'Aborted',
        certificate: null,
        protocolVersion: null,
        cipher: null,
        authorizationError: 'ABORTED',
        recommendations: [],
        findings: [],
      });
    }

    const tlsOptions = {
      host: resolvedIp,
      port,
      servername: net.isIP(hostname) ? undefined : hostname,
      // We inspect socket.authorized & authorizationError rather than throwing before cert inspection
      rejectUnauthorized: false,
      timeout: timeoutMs,
    };
    if (ca) tlsOptions.ca = ca;

    let settled = false;
    const socket = tls.connect(tlsOptions);

    const done = (result) => {
      if (settled) return;
      settled = true;
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      try { socket.destroy(); } catch (_) { /* ignore */ }
      resolve(result);
    };

    const onAbort = () => {
      done({
        httpsEnabled: true,
        certificateValid: false,
        hostnameMatched: false,
        status: 'Aborted',
        certificate: null,
        protocolVersion: null,
        cipher: null,
        authorizationError: 'ABORTED',
        recommendations: [],
        findings: [],
      });
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate(false);
      const protocolVersion = socket.getProtocol ? socket.getProtocol() : null;
      const cipherInfo = socket.getCipher ? socket.getCipher() : null;
      const authorized = Boolean(socket.authorized);
      const authError = socket.authorizationError || null;

      const hasCert = cert && Object.keys(cert).length > 0;
      let hostnameMatched = false;
      let hostnameError = null;
      if (hasCert) {
        if (net.isIP(hostname)) {
          // Check IP SAN if target is raw IP
          const identityErr = tls.checkServerIdentity(hostname, cert);
          hostnameMatched = !identityErr;
          hostnameError = identityErr ? identityErr.message : null;
        } else {
          const identityErr = tls.checkServerIdentity(hostname, cert);
          hostnameMatched = !identityErr;
          hostnameError = identityErr ? identityErr.message : null;
        }
      }

      const now = Date.now();
      const validFromMs = hasCert && cert.valid_from ? Date.parse(cert.valid_from) : NaN;
      const validToMs = hasCert && cert.valid_to ? Date.parse(cert.valid_to) : NaN;
      const isExpired = Number.isFinite(validToMs) ? validToMs < now : true;
      const isNotYetValid = Number.isFinite(validFromMs) ? validFromMs > now : false;
      const daysRemaining = Number.isFinite(validToMs)
        ? Math.floor((validToMs - now) / (1000 * 60 * 60 * 24))
        : null;

      const certificateValid = authorized && hostnameMatched && !isExpired && !isNotYetValid;

      const findings = [];
      const recommendations = [];

      if (!hasCert) {
        findings.push({
          id: 'ssl-no-cert',
          category: 'SSL/TLS',
          title: 'No TLS peer certificate presented',
          severity: 'Critical',
          description: 'The server completed a connection without presenting a valid X.509 certificate.',
          whyItMatters: 'Clients cannot verify the identity of the server.',
          recommendation: 'Install a valid TLS certificate signed by a trusted Certificate Authority.',
          technicalDetails: `Host: ${hostname}:${port}`,
        });
      } else {
        if (isExpired) {
          findings.push({
            id: 'ssl-cert-expired',
            category: 'SSL/TLS',
            title: 'SSL/TLS certificate has expired',
            severity: 'Critical',
            description: `The server certificate expired on ${cert.valid_to}.`,
            whyItMatters: 'Modern browsers block expired certificates with security warnings, breaking trust and exposing users to downgrade or MITM risks.',
            recommendation: 'Renew and deploy a valid certificate immediately and automate renewal (e.g., ACME / Certbot).',
            technicalDetails: `Valid To: ${cert.valid_to}, Subject: ${formatDistinguishedName(cert.subject)}`,
          });
        } else if (isNotYetValid) {
          findings.push({
            id: 'ssl-cert-not-yet-valid',
            category: 'SSL/TLS',
            title: 'SSL/TLS certificate is not yet valid',
            severity: 'High',
            description: `The certificate validity window begins in the future (${cert.valid_from}).`,
            whyItMatters: 'Browsers will reject certificates whose validity start date has not been reached.',
            recommendation: 'Verify server clock synchronization (NTP) and certificate issuance timestamps.',
            technicalDetails: `Valid From: ${cert.valid_from}`,
          });
        } else if (daysRemaining !== null && daysRemaining <= 30) {
          findings.push({
            id: 'ssl-cert-expiring-soon',
            category: 'SSL/TLS',
            title: `SSL/TLS certificate expires soon (${daysRemaining} days remaining)`,
            severity: 'Low',
            description: `The certificate expires on ${cert.valid_to}.`,
            whyItMatters: 'An unrenewed certificate will cause site outages and browser security warnings once expired.',
            recommendation: 'Renew the TLS certificate before expiration and verify automated renewal.',
            technicalDetails: `Valid To: ${cert.valid_to}, Days Remaining: ${daysRemaining}`,
          });
        }

        if (!hostnameMatched) {
          findings.push({
            id: 'ssl-hostname-mismatch',
            category: 'SSL/TLS',
            title: 'Certificate hostname does not match target domain',
            severity: 'Critical',
            description: `The certificate Subject/SAN does not match "${hostname}".`,
            whyItMatters: 'Hostname mismatches indicate misconfiguration or a possible man-in-the-middle interception.',
            recommendation: `Issue a certificate whose Subject Alternative Names (SANs) include "${hostname}".`,
            technicalDetails: hostnameError || `SANs: ${cert.subjectaltname || 'None'}`,
          });
        }

        if (!authorized && !isExpired && hostnameMatched) {
          findings.push({
            id: 'ssl-untrusted-cert',
            category: 'SSL/TLS',
            title: 'SSL/TLS certificate chain is not trusted',
            severity: 'High',
            description: `Certificate trust validation failed (${authError || 'untrusted issuer'}).`,
            whyItMatters: 'Self-signed certificates or incomplete intermediate chains cause browser warnings and prevent clients from verifying authenticity.',
            recommendation: 'Use a certificate issued by a publicly trusted CA and serve the full intermediate certificate chain.',
            technicalDetails: `Authorization Error: ${authError || 'Unknown'}, Issuer: ${formatDistinguishedName(cert.issuer)}`,
          });
        }
      }

      if (protocolVersion === 'TLSv1' || protocolVersion === 'TLSv1.1') {
        findings.push({
          id: 'ssl-legacy-tls',
          category: 'SSL/TLS',
          title: `Deprecated TLS protocol negotiated (${protocolVersion})`,
          severity: 'High',
          description: `The server negotiated ${protocolVersion}, which is deprecated due to known cryptographic weaknesses.`,
          whyItMatters: 'TLS 1.0 and 1.1 are vulnerable to downgrade and padding oracle attacks and are deprecated by major browsers.',
          recommendation: 'Disable TLS 1.0 and TLS 1.1 on the server and require TLS 1.2 or TLS 1.3.',
          technicalDetails: `Negotiated Protocol: ${protocolVersion}, Cipher: ${cipherInfo?.name || 'Unknown'}`,
        });
      }

      if (findings.length === 0) {
        recommendations.push('TLS configuration looks healthy. Keep automated certificate renewal enabled and prefer TLS 1.3 where supported.');
      } else {
        for (const f of findings) recommendations.push(f.recommendation);
      }

      let status = 'Valid configuration';
      if (isExpired) status = 'Expired certificate';
      else if (!hostnameMatched) status = 'Hostname mismatch';
      else if (!authorized) status = 'Untrusted certificate';
      else if (protocolVersion === 'TLSv1' || protocolVersion === 'TLSv1.1') status = 'Weak TLS protocol';

      done({
        httpsEnabled: true,
        certificateValid,
        hostnameMatched,
        status,
        protocolVersion,
        cipher: cipherInfo ? `${cipherInfo.name}${cipherInfo.standardName ? ` (${cipherInfo.standardName})` : ''}` : null,
        authorizationError: authError,
        certificate: hasCert
          ? {
              subject: formatDistinguishedName(cert.subject),
              issuer: formatDistinguishedName(cert.issuer),
              validFrom: cert.valid_from || null,
              validTo: cert.valid_to || null,
              daysRemaining,
              isExpired,
              serialNumber: cert.serialNumber || null,
              subjectAltNames: cert.subjectaltname || null,
              fingerprint256: cert.fingerprint256 || null,
            }
          : null,
        recommendations: [...new Set(recommendations)],
        findings,
      });
    });

    socket.on('timeout', () => {
      done({
        httpsEnabled: true,
        certificateValid: false,
        hostnameMatched: false,
        status: 'TLS Handshake Timeout',
        certificate: null,
        protocolVersion: null,
        cipher: null,
        authorizationError: 'ETIMEDOUT',
        recommendations: ['Verify port 443 is reachable and TLS handshake completes promptly.'],
        findings: [
          {
            id: 'ssl-timeout',
            category: 'SSL/TLS',
            title: 'TLS handshake timed out',
            severity: 'High',
            description: `Could not complete TLS handshake with ${hostname}:${port} within ${timeoutMs / 1000}s.`,
            whyItMatters: 'Clients cannot establish an encrypted HTTPS connection reliably.',
            recommendation: 'Ensure HTTPS is listening on the target port and firewall rules permit TLS connections.',
            technicalDetails: `Host: ${hostname}:${port}`,
          },
        ],
      });
    });

    socket.on('error', (err) => {
      done({
        httpsEnabled: true,
        certificateValid: false,
        hostnameMatched: false,
        status: 'TLS Connection Error',
        certificate: null,
        protocolVersion: null,
        cipher: null,
        authorizationError: err.code || err.message,
        recommendations: ['Ensure a valid TLS service is listening on the target HTTPS port.'],
        findings: [
          {
            id: 'ssl-connection-error',
            category: 'SSL/TLS',
            title: 'TLS connection failed',
            severity: 'High',
            description: `TLS handshake failed: ${err.message}`,
            whyItMatters: 'The server failed to negotiate a secure TLS session.',
            recommendation: 'Verify TLS server configuration, supported cipher suites, and certificate files.',
            technicalDetails: `Error: ${err.code || err.message}`,
          },
        ],
      });
    });
  });
}

module.exports = { analyzeSslTls };

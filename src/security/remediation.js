/**
 * Module 3.C: Rule-Based Security Remediation Assistant
 * Enriches findings with deterministic insecure/secure configuration examples and verification steps.
 */
const REMEDIATION_KB = {
  'ssl-no-https': {
    insecureExample: 'Server listens only on http://example.com:80 without TLS.',
    secureExample: 'server {\n  listen 443 ssl http2;\n  ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;\n}',
    verificationSteps: [
      'Open https://example.com in your browser and confirm the padlock icon appears with no security warnings.',
      'Or run curl -I https://example.com to confirm it responds with HTTP 200 over HTTPS.',
    ],
  },
  'ssl-cert-expired': {
    insecureExample: 'Using an HTTPS certificate whose expiration date has passed.',
    secureExample: 'Automate certificate renewal via ACME/Certbot (certbot renew --dry-run) 30 days before expiry.',
    verificationSteps: [
      'Click the padlock icon in your browser address bar to confirm the certificate expiration date is in the future.',
      'Check that automatic renewal (such as Certbot) is turned on.',
    ],
  },
  'ssl-hostname-mismatch': {
    insecureExample: 'Certificate only lists old.example.com while the site serves example.com.',
    secureExample: 'Issue a certificate covering all served domains (DNS:example.com, DNS:www.example.com).',
    verificationSteps: [
      'Confirm your SSL certificate lists the exact domain name (with and without www) that visitors use.',
    ],
  },
  'ssl-untrusted-cert': {
    insecureExample: 'Using a self-signed certificate or missing intermediate CA certificates.',
    secureExample: 'Use fullchain.pem from a trusted certificate provider (like Let\'s Encrypt) so browsers trust the full chain.',
    verificationSteps: [
      'Open your site in a private/incognito browser window and confirm there are no certificate warnings.',
    ],
  },
  'ssl-legacy-tls': {
    insecureExample: 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;',
    secureExample: 'ssl_protocols TLSv1.2 TLSv1.3;',
    verificationSteps: [
      'Make sure outdated TLS 1.0 and 1.1 protocols are turned off and only TLS 1.2 and 1.3 are allowed.',
    ],
  },
  'hdr-missing-csp': {
    insecureExample: '# No Content-Security-Policy header returned',
    secureExample: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';",
    verificationSteps: [
      'Check response headers in browser DevTools (Network tab) or with curl -I <url>.',
      'Test your pages to make sure Content-Security-Policy does not block legitimate scripts or images.',
    ],
  },
  'hdr-weak-csp': {
    insecureExample: "Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval';",
    secureExample: "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none';",
    verificationSteps: [
      'Confirm your Content-Security-Policy does not rely on unsafe-inline, unsafe-eval, or wildcard (*) script sources.',
    ],
  },
  'hdr-missing-hsts': {
    insecureExample: '# No Strict-Transport-Security header on HTTPS response',
    secureExample: 'Strict-Transport-Security: max-age=31536000; includeSubDomains',
    verificationSteps: [
      'Confirm Strict-Transport-Security is sent over HTTPS with max-age set to at least 15552000 (6 months).',
    ],
  },
  'hdr-weak-hsts': {
    insecureExample: 'Strict-Transport-Security: max-age=60',
    secureExample: 'Strict-Transport-Security: max-age=31536000; includeSubDomains',
    verificationSteps: [
      'Confirm max-age is at least 15552000 (6 months) or 31536000 (1 year).',
    ],
  },
  'hdr-missing-xcto': {
    insecureExample: '# No X-Content-Type-Options header',
    secureExample: 'X-Content-Type-Options: nosniff',
    verificationSteps: [
      'Check your server response headers to confirm X-Content-Type-Options: nosniff is present.',
    ],
  },
  'hdr-missing-xfo': {
    insecureExample: '# No X-Frame-Options or CSP frame-ancestors directive',
    secureExample: "X-Frame-Options: SAMEORIGIN\nContent-Security-Policy: frame-ancestors 'self';",
    verificationSteps: [
      'Confirm outside websites cannot embed your page inside an <iframe>.',
    ],
  },
  'hdr-missing-referrer': {
    insecureExample: '# No Referrer-Policy header',
    secureExample: 'Referrer-Policy: strict-origin-when-cross-origin',
    verificationSteps: [
      'Check response headers in browser DevTools to confirm Referrer-Policy is present.',
    ],
  },
  'hdr-missing-permissions': {
    insecureExample: '# No Permissions-Policy header',
    secureExample: 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
    verificationSteps: [
      'Confirm Permissions-Policy blocks unused device features like camera, microphone, and location.',
    ],
  },
  'cookie-no-secure': {
    insecureExample: 'Set-Cookie: session_id=<token>; Path=/; HttpOnly',
    secureExample: 'Set-Cookie: session_id=<token>; Path=/; Secure; HttpOnly; SameSite=Lax',
    verificationSteps: [
      'Check Set-Cookie in browser DevTools (Network tab) to confirm the Secure flag is included.',
    ],
  },
  'cookie-no-httponly': {
    insecureExample: 'Set-Cookie: session_id=<token>; Path=/; Secure',
    secureExample: 'Set-Cookie: session_id=<token>; Path=/; Secure; HttpOnly; SameSite=Lax',
    verificationSteps: [
      'Confirm login or session cookies include HttpOnly so browser scripts cannot read them.',
    ],
  },
  'cookie-no-samesite': {
    insecureExample: 'Set-Cookie: session_id=<token>; Path=/; Secure; HttpOnly',
    secureExample: 'Set-Cookie: session_id=<token>; Path=/; Secure; HttpOnly; SameSite=Lax',
    verificationSteps: [
      'Check Set-Cookie settings and confirm SameSite=Lax or SameSite=Strict is set.',
    ],
  },
  'misconfig-no-http-redirect': {
    insecureExample: 'http://example.com loads normally instead of redirecting to https://example.com',
    secureExample: 'server { listen 80; return 301 https://$host$request_uri; }',
    verificationSteps: [
      'Visit http://example.com in a browser and confirm it automatically switches to https://example.com.',
    ],
  },
  'misconfig-mixed-content': {
    insecureExample: '<script src="http://cdn.example.com/app.js"></script> loaded on an HTTPS page',
    secureExample: '<script src="https://cdn.example.com/app.js"></script>',
    verificationSteps: [
      'Check browser DevTools Console to make sure there are no insecure "mixed content" warnings.',
    ],
  },
  'misconfig-server-disclosure': {
    insecureExample: 'Server: Apache/2.4.49 (Ubuntu)\nX-Powered-By: PHP/7.4.3',
    secureExample: 'ServerTokens Prod\nServerSignature Off\napp.disable("x-powered-by")',
    verificationSteps: [
      'Check response headers and confirm exact server and software version numbers are hidden.',
    ],
  },
  'misconfig-directory-listing': {
    insecureExample: 'Options +Indexes (shows a public "Index of /" folder listing)',
    secureExample: 'Options -Indexes (Nginx: autoindex off;)',
    verificationSteps: [
      'Open folder URLs in a browser and confirm visitors see a 403/404 or normal page instead of a file list.',
    ],
  },
  'misconfig-exposed-endpoint': {
    insecureExample: 'Web server exposes /.git/HEAD or /server-status publicly with HTTP 200',
    secureExample: 'location ~ /\\. { deny all; return 404; }',
    verificationSteps: [
      'Check that hidden folders (like /.git) and internal status pages return 403 or 404 to public visitors.',
    ],
  },
  'misconfig-downgrade-redirect': {
    insecureExample: 'HTTPS link redirects visitors back to an unencrypted http:// address',
    secureExample: 'Ensure all redirect targets use https:// addresses.',
    verificationSteps: [
      'Follow your site redirects and confirm every step stays on https://.',
    ],
  },
};

function findRemediationTemplate(findingId = '') {
  if (REMEDIATION_KB[findingId]) return REMEDIATION_KB[findingId];
  for (const prefix of Object.keys(REMEDIATION_KB)) {
    if (findingId.startsWith(prefix)) return REMEDIATION_KB[prefix];
  }
  return null;
}

function enrichFinding(finding) {
  const tpl = findRemediationTemplate(finding.id || '');
  return {
    ...finding,
    findingKey: finding.findingKey || finding.id,
    evidence: finding.evidence || finding.technicalDetails || 'Observed during website check.',
    potentialImpact: finding.potentialImpact || finding.whyItMatters || finding.description,
    whyItMatters: finding.whyItMatters || finding.potentialImpact || finding.description,
    insecureExample: finding.insecureExample || tpl?.insecureExample || 'Setting missing or left at default.',
    secureExample: finding.secureExample || tpl?.secureExample || finding.recommendation,
    verificationSteps: finding.verificationSteps || tpl?.verificationSteps || [
      'Run SecurePage again after updating your settings to confirm the issue is fixed.',
    ],
  };
}

module.exports = { enrichFinding, REMEDIATION_KB };

-- Optional demo seed data for SecurePage normalized MySQL schema
USE securepage;

INSERT IGNORE INTO websites (origin, hostname)
VALUES ('https://example.com', 'example.com');

SET @site_id = (SELECT id FROM websites WHERE origin = 'https://example.com' LIMIT 1);

INSERT INTO scans (
  website_id, url, strategy, security_score, security_rating,
  performance_score, accessibility_score, seo_score, best_practices_score,
  prewarmed, technology_results, misconfig_results
) VALUES (
  @site_id,
  'https://example.com/',
  'mobile',
  72,
  'Needs improvement',
  100,
  100,
  80,
  100,
  0,
  JSON_OBJECT('cdn', JSON_ARRAY(JSON_OBJECT('name', 'Cloudflare', 'evidence', 'CF-Ray header'))),
  JSON_OBJECT('directoryListing', false, 'securityTxtPresent', false)
);

SET @scan_id = LAST_INSERT_ID();

INSERT INTO ssl_results (
  scan_id, https_enabled, certificate_valid, hostname_matched, status, protocol_version, issuer, http_redirects_to_https
) VALUES (
  @scan_id, 1, 1, 1, 'Valid configuration', 'TLSv1.3', 'SSL Corporation', 1
);

INSERT INTO security_findings (
  scan_id, finding_key, category, title, severity, status, score_impact,
  evidence, explanation, potential_impact, recommendation
) VALUES (
  @scan_id,
  'hdr-missing-csp',
  'HTTP Headers',
  'Missing Content-Security-Policy (CSP) header',
  'Medium',
  'Open',
  -8,
  'Header Content-Security-Policy not present in HTTP response.',
  'The response does not include a Content-Security-Policy header.',
  'CSP provides an important defense-in-depth layer against XSS.',
  'Define a strict Content-Security-Policy header.'
);

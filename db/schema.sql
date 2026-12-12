-- SecurePage Normalized MySQL Database Schema
CREATE DATABASE IF NOT EXISTS securepage
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE securepage;

CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  username VARCHAR(100) NOT NULL,
  email VARCHAR(255) NOT NULL,
  role VARCHAR(32) NOT NULL DEFAULT 'analyst',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS websites (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  origin VARCHAR(512) NOT NULL,
  hostname VARCHAR(255) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_websites_origin (origin(191)),
  INDEX idx_websites_hostname (hostname)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scans (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  website_id BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NULL,
  url VARCHAR(2048) NOT NULL,
  strategy VARCHAR(16) NOT NULL DEFAULT 'mobile',
  scanned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  security_score TINYINT UNSIGNED NULL,
  security_rating VARCHAR(40) NULL,
  performance_score TINYINT UNSIGNED NULL,
  accessibility_score TINYINT UNSIGNED NULL,
  seo_score TINYINT UNSIGNED NULL,
  best_practices_score TINYINT UNSIGNED NULL,
  prewarmed TINYINT(1) NOT NULL DEFAULT 0,
  technology_results JSON NULL,
  misconfig_results JSON NULL,
  PRIMARY KEY (id),
  INDEX idx_scans_scanned_at (scanned_at DESC),
  INDEX idx_scans_website_time (website_id, scanned_at DESC),
  CONSTRAINT fk_scans_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
  CONSTRAINT fk_scans_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS security_findings (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  scan_id BIGINT UNSIGNED NOT NULL,
  finding_key VARCHAR(191) NOT NULL,
  category VARCHAR(64) NOT NULL,
  title VARCHAR(255) NOT NULL,
  severity VARCHAR(24) NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'Open',
  score_impact SMALLINT NOT NULL DEFAULT 0,
  evidence TEXT NULL,
  explanation TEXT NULL,
  potential_impact TEXT NULL,
  recommendation TEXT NULL,
  PRIMARY KEY (id),
  INDEX idx_findings_scan (scan_id),
  INDEX idx_findings_severity (severity),
  INDEX idx_findings_category (category),
  CONSTRAINT fk_findings_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ssl_results (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  scan_id BIGINT UNSIGNED NOT NULL,
  https_enabled TINYINT(1) NOT NULL DEFAULT 0,
  certificate_valid TINYINT(1) NOT NULL DEFAULT 0,
  hostname_matched TINYINT(1) NOT NULL DEFAULT 0,
  status VARCHAR(64) NOT NULL,
  protocol_version VARCHAR(32) NULL,
  issuer VARCHAR(255) NULL,
  valid_to VARCHAR(64) NULL,
  http_redirects_to_https TINYINT(1) NULL,
  details_json JSON NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_ssl_scan (scan_id),
  CONSTRAINT fk_ssl_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS header_results (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  scan_id BIGINT UNSIGNED NOT NULL,
  good_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  weak_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  missing_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  checks_json JSON NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_headers_scan (scan_id),
  CONSTRAINT fk_headers_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cookie_results (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  scan_id BIGINT UNSIGNED NOT NULL,
  total_cookies SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  insecure_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  cookies_json JSON NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_cookies_scan (scan_id),
  CONSTRAINT fk_cookies_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS performance_results (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  scan_id BIGINT UNSIGNED NOT NULL,
  fcp VARCHAR(32) NULL,
  lcp VARCHAR(32) NULL,
  tbt VARCHAR(32) NULL,
  cls VARCHAR(32) NULL,
  speed_index VARCHAR(32) NULL,
  tti VARCHAR(32) NULL,
  lhr_report MEDIUMTEXT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_perf_scan (scan_id),
  CONSTRAINT fk_perf_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_comparisons (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  website_id BIGINT UNSIGNED NOT NULL,
  base_scan_id BIGINT UNSIGNED NOT NULL,
  target_scan_id BIGINT UNSIGNED NOT NULL,
  score_delta SMALLINT NOT NULL DEFAULT 0,
  new_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  resolved_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  unchanged_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  comparison_json JSON NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  INDEX idx_comp_website (website_id, created_at DESC),
  CONSTRAINT fk_comp_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
  CONSTRAINT fk_comp_base FOREIGN KEY (base_scan_id) REFERENCES scans(id) ON DELETE CASCADE,
  CONSTRAINT fk_comp_target FOREIGN KEY (target_scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

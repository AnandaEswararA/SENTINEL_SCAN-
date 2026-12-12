const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DEFAULT_HASHES_PATH = path.join(__dirname, '..', '..', 'data', 'threat-intel', 'malware-hashes.json');

const EICAR_SIGNATURE = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}' + '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!' + '$H+H*';

const DANGEROUS_EXTENSIONS = new Set([
  '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe',
  '.js', '.jse', '.wsf', '.wsh', '.hta', '.msi', '.com', '.pif', '.jar',
]);

const SCRIPT_AND_TEXT_EXTENSIONS = new Set([
  '.txt', '.log', '.md', '.json', '.xml', '.html', '.htm', '.svg',
  '.js', '.mjs', '.cjs', '.ts', '.php', '.py', '.rb', '.sh', '.bash',
  '.ps1', '.bat', '.cmd', '.vbs', '.hta', '.css', '.csv',
]);

const EXECUTABLE_EXTENSIONS = new Set(['.exe', '.dll', '.scr', '.sys', '.ocx', '.elf', '.bin']);

const SIGNATURE_RULES = [
  {
    id: 'sig-php-webshell',
    name: 'PHP Webshell / Remote Code Execution Pattern',
    severity: 'Malicious',
    pattern: /(eval\s*\(\s*(base64_decode|gzinflate|str_rot13)|system\s*\(\s*\$_(GET|POST|REQUEST)|shell_exec\s*\(|passthru\s*\()/i,
    recommendation: 'Quarantine this file immediately and audit the server directory for unauthorized uploads.',
  },
  {
    id: 'sig-powershell-dropper',
    name: 'Obfuscated PowerShell Dropper Pattern',
    severity: 'Malicious',
    pattern: /(Invoke-Expression|IEX\s*\(.*Net\.WebClient|DownloadString\s*\(|-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})/i,
    recommendation: 'Do not execute this script. Review downloaded PowerShell payloads in an isolated sandbox.',
  },
  {
    id: 'sig-reverse-shell',
    name: 'Reverse Shell Command Pattern',
    severity: 'Malicious',
    pattern: /(\/dev\/tcp\/[\w.-]+\/\d+|nc\s+-e\s+\/bin\/(sh|bash)|bash\s+-i\s+>&\s*\/dev\/tcp)/i,
    recommendation: 'Remove this file and inspect host/network logs for unauthorized command-and-control attempts.',
  },
  {
    id: 'sig-js-dropper',
    name: 'Suspicious Script Dropper / WScript Shell Execution',
    severity: 'Malicious',
    pattern: /(WScript\.Shell|ActiveXObject\s*\(\s*["']WScript|eval\s*\(\s*atob\s*\(|document\.write\s*\(\s*unescape\s*\()/i,
    recommendation: 'Do not open or run this script outside a controlled analysis sandbox.',
  },
  {
    id: 'sig-macro-exec',
    name: 'Auto-Executing Macro with Shell Execution',
    severity: 'Suspicious',
    pattern: /(AutoOpen|Document_Open|Workbook_Open)[\s\S]{0,400}(Shell\s*\(|CreateObject\s*\()/i,
    recommendation: 'Disable macros and verify document origin before opening.',
  },
];

function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName || 'uploaded-file.bin'));
  return base.replace(/[\x00-\x1f\x7f<>:"/\\|?*]/g, '_').slice(0, 180) || 'uploaded-file.bin';
}

function detectMagicType(buffer) {
  if (!buffer || buffer.length === 0) return { type: 'Empty', category: 'empty' };

  const hex4 = buffer.subarray(0, 4).toString('hex').toLowerCase();
  const ascii4 = buffer.subarray(0, 4).toString('ascii');

  if (buffer[0] === 0x4d && buffer[1] === 0x5a) {
    return { type: 'Windows PE Executable (MZ)', category: 'executable' };
  }
  if (hex4 === '7f454c46') {
    return { type: 'Linux ELF Executable', category: 'executable' };
  }
  if (['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', 'cafebabe'].includes(hex4)) {
    return { type: 'Mach-O / Java Class Binary', category: 'executable' };
  }
  if (ascii4 === '%PDF') {
    return { type: 'PDF Document (%PDF)', category: 'pdf' };
  }
  if (hex4 === '504b0304' || hex4 === '504b0506') {
    return { type: 'ZIP / Office OpenXML / JAR Archive', category: 'archive' };
  }
  if (hex4 === '89504e47') {
    return { type: 'PNG Image', category: 'image' };
  }
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { type: 'JPEG Image', category: 'image' };
  }
  if (ascii4 === 'GIF8') {
    return { type: 'GIF Image', category: 'image' };
  }
  if (buffer.subarray(0, 2).toString('ascii') === '#!') {
    return { type: 'Unix Script (#! shebang)', category: 'script' };
  }

  // Check if mostly printable UTF-8/ASCII text
  const sample = buffer.subarray(0, Math.min(buffer.length, 4096));
  let nonText = 0;
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if (b === 0 || (b < 9) || (b > 13 && b < 32)) nonText++;
  }
  if (nonText / sample.length < 0.05) {
    return { type: 'Plain Text / Script', category: 'text' };
  }
  return { type: 'Generic Binary Data', category: 'binary' };
}

function calculateShannonEntropy(buffer) {
  if (!buffer || buffer.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i++) {
    counts[buffer[i]]++;
  }
  let entropy = 0;
  const len = buffer.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function loadHashFeed(hashesPath) {
  try {
    const data = JSON.parse(fs.readFileSync(hashesPath, 'utf8'));
    return Array.isArray(data.hashes) ? data.hashes : [];
  } catch (_) {
    return [];
  }
}

function createFileMalwareScanner(options = {}) {
  const hashesPath = options.hashesPath || DEFAULT_HASHES_PATH;

  function scanBuffer({ filename, buffer }) {
    if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
      throw new Error('Uploaded file is empty');
    }

    const cleanName = sanitizeFilename(filename);
    const ext = path.extname(cleanName).toLowerCase();
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    const md5 = crypto.createHash('md5').update(buffer).digest('hex');
    const magic = detectMagicType(buffer);
    const entropy = calculateShannonEntropy(buffer);

    const detections = [];
    const engineResults = [];

    // Engine 1: Cryptographic Hash Lookup (SHA-256 & MD5)
    const knownHashes = loadHashFeed(hashesPath);
    const hashMatch = knownHashes.find(
      (h) => (h.sha256 && h.sha256.toLowerCase() === sha256) || (h.md5 && h.md5.toLowerCase() === md5)
    );
    if (hashMatch) {
      detections.push({
        engine: 'Local Malware Hash Feed',
        severity: hashMatch.severity || 'Malicious',
        name: hashMatch.name || 'Known Malware Hash',
        evidence: `SHA-256 matched "${hashMatch.name}" (${hashMatch.family || 'Malware'})`,
        recommendation: 'Do not open or execute this file. Quarantine or delete it immediately.',
      });
      engineResults.push({ engine: 'Local Malware Hash Feed (SHA-256 / MD5)', verdict: hashMatch.severity || 'Malicious' });
    } else {
      engineResults.push({ engine: 'Local Malware Hash Feed (SHA-256 / MD5)', verdict: 'Clean' });
    }

    // Engine 2: EICAR & Malware Script/Webshell Signature Scanner
    // Scan ASCII/latin1 view of up to 2MB for static text signatures
    const textSample = buffer.subarray(0, Math.min(buffer.length, 2 * 1024 * 1024)).toString('latin1');
    let sigVerdict = 'Clean';

    if (textSample.includes(EICAR_SIGNATURE)) {
      sigVerdict = 'Malicious';
      if (!hashMatch) {
        detections.push({
          engine: 'Static Signature Scanner',
          severity: 'Malicious',
          name: 'EICAR-Standard-AntiVirus-Test-File Signature',
          evidence: 'File contains the standard EICAR antivirus test signature string.',
          recommendation: 'Standard benign antivirus test pattern detected.',
        });
      }
    }

    for (const rule of SIGNATURE_RULES) {
      if (rule.pattern.test(textSample)) {
        if (rule.severity === 'Malicious') sigVerdict = 'Malicious';
        else if (sigVerdict !== 'Malicious') sigVerdict = 'Suspicious';

        detections.push({
          engine: 'Static Signature Scanner',
          severity: rule.severity,
          name: rule.name,
          evidence: `Matched static signature rule "${rule.id}"`,
          recommendation: rule.recommendation,
        });
      }
    }
    engineResults.push({ engine: 'Static Signature & Webshell Scanner', verdict: sigVerdict });

    // Engine 3: Magic-Byte Spoofing & Double Extension Detector
    let spoofVerdict = 'Clean';
    const hasDoubleExt = /\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt)\.(exe|scr|bat|cmd|ps1|vbs|js|hta)$/i.test(cleanName);
    if (hasDoubleExt) {
      spoofVerdict = 'Malicious';
      detections.push({
        engine: 'Magic-Byte & Extension Analyzer',
        severity: 'Malicious',
        name: 'Disguised Double-Extension Executable Lure',
        evidence: `Filename "${cleanName}" hides an executable extension behind a document/image extension.`,
        recommendation: 'Treat double-extension files as high-risk malware lures and do not open them.',
      });
    }

    const claimsDocumentOrImage = ['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.txt', '.doc', '.docx', '.csv'].includes(ext);
    if (claimsDocumentOrImage && magic.category === 'executable') {
      spoofVerdict = 'Malicious';
      detections.push({
        engine: 'Magic-Byte & Extension Analyzer',
        severity: 'Malicious',
        name: 'File Extension Spoofing (Executable Disguised as Document/Image)',
        evidence: `File claims extension "${ext}" but header magic bytes identify "${magic.type}".`,
        recommendation: 'Block and quarantine this file immediately; executable binaries masquerading as documents are a classic malware technique.',
      });
    } else if (DANGEROUS_EXTENSIONS.has(ext) && !hasDoubleExt) {
      if (spoofVerdict === 'Clean') spoofVerdict = 'Suspicious';
      detections.push({
        engine: 'Magic-Byte & Extension Analyzer',
        severity: 'Suspicious',
        name: `Potentially Dangerous Executable/Script File Type (${ext})`,
        evidence: `Extension "${ext}" (${magic.type}) can execute native code or system scripts.`,
        recommendation: 'Only execute binaries or scripts from verified, digitally signed publishers.',
      });
    }
    engineResults.push({ engine: 'Magic-Byte & Extension Spoofing Detector', verdict: spoofVerdict });

    // Engine 4: Shannon Entropy / Packed Binary Heuristic
    let entropyVerdict = 'Clean';
    const isExeOrScript = magic.category === 'executable' || EXECUTABLE_EXTENSIONS.has(ext) || SCRIPT_AND_TEXT_EXTENSIONS.has(ext);
    if (isExeOrScript && buffer.length >= 512 && entropy >= 7.2) {
      entropyVerdict = 'Suspicious';
      detections.push({
        engine: 'Shannon Entropy & Packer Analyzer',
        severity: 'Suspicious',
        name: 'High-Entropy Packed or Obfuscated Payload',
        evidence: `Shannon entropy is ${entropy} bits/byte (>= 7.2 threshold) inside ${magic.type}.`,
        recommendation: 'High entropy in executables or scripts often indicates packing, encryption, or obfuscation. Inspect in a sandbox before running.',
      });
    }
    engineResults.push({ engine: 'Shannon Entropy & Packer Analyzer', verdict: entropyVerdict });

    // Engine 5: PDF Active-Content Risk Check
    let pdfVerdict = 'Clean';
    if (magic.category === 'pdf' || ext === '.pdf') {
      const pdfActions = [];
      if (/\/JavaScript\b|\/JS\b/.test(textSample)) pdfActions.push('/JavaScript');
      if (/\/Launch\b/.test(textSample)) pdfActions.push('/Launch');
      if (/\/OpenAction\b|\/AA\b/.test(textSample)) pdfActions.push('/OpenAction');
      if (/\/EmbeddedFile\b/.test(textSample)) pdfActions.push('/EmbeddedFile');

      if (pdfActions.length > 0) {
        pdfVerdict = 'Suspicious';
        detections.push({
          engine: 'PDF Active-Content Analyzer',
          severity: 'Suspicious',
          name: 'PDF Contains Embedded Scripts or Auto-Launch Actions',
          evidence: `Detected PDF action tags: ${pdfActions.join(', ')}`,
          recommendation: 'Open suspicious PDFs only in a sandboxed viewer with JavaScript disabled.',
        });
      }
    }
    engineResults.push({ engine: 'PDF Active-Content Risk Analyzer', verdict: pdfVerdict });

    const maliciousCount = engineResults.filter((e) => e.verdict === 'Malicious').length;
    const suspiciousCount = engineResults.filter((e) => e.verdict === 'Suspicious').length;

    let verdict = 'Clean';
    let threatStatus = 'Clean (No Threats Detected)';
    if (maliciousCount > 0) {
      verdict = 'Malicious';
      threatStatus = 'Malicious';
    } else if (suspiciousCount > 0) {
      verdict = 'Suspicious';
      threatStatus = 'Suspicious';
    }

    let score = 100;
    for (const d of detections) {
      score -= d.severity === 'Malicious' ? 45 : 20;
    }
    score = Math.max(0, Math.min(100, score));

    return {
      scannedAt: new Date().toISOString(),
      filename: cleanName,
      sizeBytes: buffer.length,
      declaredExtension: ext || '(none)',
      detectedType: magic.type,
      sha256,
      md5,
      entropy,
      verdict,
      threatStatus,
      score,
      stats: {
        malicious: maliciousCount,
        suspicious: suspiciousCount,
        clean: engineResults.length - maliciousCount - suspiciousCount,
        totalEngines: engineResults.length,
      },
      engineResults,
      detections,
      disclaimer:
        'Static local file analysis inspects hashes, magic bytes, Shannon entropy, and known signatures in memory without executing the file. Clean status does not guarantee absence of unknown zero-day malware.',
    };
  }

  return { scanBuffer, EICAR_SIGNATURE };
}

module.exports = {
  createFileMalwareScanner,
  detectMagicType,
  calculateShannonEntropy,
  sanitizeFilename,
  EICAR_SIGNATURE,
};

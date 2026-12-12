/**
 * Module E: Web Technology Fingerprinting
 * Separates concrete HTTP/HTML evidence from inferences and detects exposed version indicators.
 */
function addIndicator(list, name, evidence, version = null, outdatedHint = null) {
  if (!name) return;
  if (!list.some((item) => item.name === name)) {
    list.push({
      name,
      version: version || null,
      evidence,
      outdatedHint: outdatedHint || null,
      confidence: version ? 'Observed header/tag' : 'Observable indicator',
    });
  }
}

function compareSemver(verStr, minMajor, minMinor) {
  const m = String(verStr || '').match(/^(\d+)\.(\d+)/);
  if (!m) return false;
  const maj = Number(m[1]);
  const min = Number(m[2]);
  return maj < minMajor || (maj === minMajor && min < minMinor);
}

function detectTechnologies({ headers = {}, cookies = [], htmlBody = '' } = {}) {
  const h = {};
  for (const [k, v] of Object.entries(headers)) {
    h[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }

  const webServer = [];
  const frameworks = [];
  const languages = [];
  const cdn = [];
  const platforms = [];
  const exposedVersions = [];

  const serverHdr = h['server'] || '';
  if (serverHdr) {
    if (/cloudflare/i.test(serverHdr) || h['cf-ray']) {
      addIndicator(cdn, 'Cloudflare', 'Server / CF-Ray header');
    }
    const nginxMatch = serverHdr.match(/nginx\/([\d.]+)/i);
    const apacheMatch = serverHdr.match(/apache\/([\d.]+)/i);
    const iisMatch = serverHdr.match(/microsoft-iis\/([\d.]+)/i);

    if (/nginx/i.test(serverHdr)) {
      const ver = nginxMatch ? nginxMatch[1] : null;
      const outdated = ver && compareSemver(ver, 1, 24) ? `Nginx ${ver} is older than current stable 1.24+ branches (indicator only)` : null;
      addIndicator(webServer, 'Nginx', `Server: ${serverHdr}`, ver, outdated);
      if (ver) exposedVersions.push({ header: 'Server', product: 'Nginx', version: ver, outdatedHint: outdated });
    } else if (/apache/i.test(serverHdr)) {
      const ver = apacheMatch ? apacheMatch[1] : null;
      const outdated = ver && compareSemver(ver, 2, 4) ? `Apache ${ver} is a legacy branch (indicator only)` : null;
      addIndicator(webServer, 'Apache HTTP Server', `Server: ${serverHdr}`, ver, outdated);
      if (ver) exposedVersions.push({ header: 'Server', product: 'Apache', version: ver, outdatedHint: outdated });
    } else if (/microsoft-iis/i.test(serverHdr)) {
      const ver = iisMatch ? iisMatch[1] : null;
      addIndicator(webServer, 'Microsoft IIS', `Server: ${serverHdr}`, ver);
      if (ver) exposedVersions.push({ header: 'Server', product: 'Microsoft IIS', version: ver });
    } else if (/litespeed/i.test(serverHdr)) {
      addIndicator(webServer, 'LiteSpeed', `Server: ${serverHdr}`);
    } else if (/caddy/i.test(serverHdr)) {
      addIndicator(webServer, 'Caddy', `Server: ${serverHdr}`);
    } else if (/gws|esf|ghs/i.test(serverHdr)) {
      addIndicator(webServer, `Google Web Server (${serverHdr})`, `Server: ${serverHdr}`);
    } else if (!/cloudflare/i.test(serverHdr)) {
      addIndicator(webServer, serverHdr, 'Server header');
    }
  }

  if (h['cf-ray']) addIndicator(cdn, 'Cloudflare', 'CF-Ray header');
  if (h['x-amz-cf-id'] || h['x-amz-cf-pop']) addIndicator(cdn, 'Amazon CloudFront', 'X-Amz-Cf-* header');
  if (h['x-vercel-id']) addIndicator(platforms, 'Vercel', 'X-Vercel-Id header');
  if (h['x-nf-request-id']) addIndicator(platforms, 'Netlify', 'X-Nf-Request-Id header');
  if (h['fly-request-id']) addIndicator(platforms, 'Fly.io', 'Fly-Request-Id header');
  if (h['x-served-by'] && /fastly/i.test(h['x-served-by'] + (h['via'] || ''))) {
    addIndicator(cdn, 'Fastly', 'X-Served-By / Via header');
  }
  if (h['x-akamai-transformed'] || /akamai/i.test(h['server'] || '')) {
    addIndicator(cdn, 'Akamai', 'Akamai response header');
  }

  const poweredBy = h['x-powered-by'] || '';
  if (poweredBy) {
    if (/express/i.test(poweredBy)) {
      addIndicator(frameworks, 'Express', `X-Powered-By: ${poweredBy}`);
      addIndicator(languages, 'Node.js', 'Inferred from Express header');
    }
    if (/next\.js/i.test(poweredBy)) {
      addIndicator(frameworks, 'Next.js', `X-Powered-By: ${poweredBy}`);
      addIndicator(languages, 'JavaScript / Node.js', 'Next.js runtime indicator');
    }
    const phpMatch = poweredBy.match(/php\/([\d.]+)/i);
    if (/php/i.test(poweredBy)) {
      const ver = phpMatch ? phpMatch[1] : null;
      const outdated = ver && compareSemver(ver, 8, 1) ? `PHP ${ver} has reached end-of-life security support (indicator only)` : null;
      addIndicator(languages, 'PHP', `X-Powered-By: ${poweredBy}`, ver, outdated);
      if (ver) exposedVersions.push({ header: 'X-Powered-By', product: 'PHP', version: ver, outdatedHint: outdated });
    } else {
      exposedVersions.push({ header: 'X-Powered-By', product: poweredBy, version: null });
    }
    if (/asp\.net/i.test(poweredBy)) {
      addIndicator(frameworks, 'ASP.NET', `X-Powered-By: ${poweredBy}`);
      addIndicator(languages, 'C# / .NET', 'ASP.NET runtime indicator');
    }
  }

  if (h['x-aspnet-version']) {
    addIndicator(frameworks, 'ASP.NET', `X-AspNet-Version: ${h['x-aspnet-version']}`, h['x-aspnet-version']);
    exposedVersions.push({ header: 'X-AspNet-Version', product: 'ASP.NET', version: h['x-aspnet-version'] });
  }

  // Cookie name indicators (names only, never values)
  for (const c of cookies) {
    const n = c.name || '';
    if (/^PHPSESSID$/i.test(n)) addIndicator(languages, 'PHP', 'PHPSESSID cookie name (inference)');
    if (/^JSESSIONID$/i.test(n)) addIndicator(languages, 'Java', 'JSESSIONID cookie name (inference)');
    if (/^ASP\.NET_SessionId$/i.test(n)) addIndicator(frameworks, 'ASP.NET', 'ASP.NET_SessionId cookie name (inference)');
    if (/^csrftoken$/i.test(n)) addIndicator(frameworks, 'Django (possible)', 'csrftoken cookie name (inference)');
    if (/^wordpress_|^wp-settings-/i.test(n)) addIndicator(platforms, 'WordPress', 'WordPress cookie name');
    if (/^__cf_bm$|^cf_clearance$/i.test(n)) addIndicator(cdn, 'Cloudflare', `${n} cookie name`);
    if (/^_shopify_/i.test(n)) addIndicator(platforms, 'Shopify', `${n} cookie name`);
  }

  // HTML markup indicators
  const bodySample = String(htmlBody || '').slice(0, 200000);
  const generatorMatch = bodySample.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)
    || bodySample.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i);
  if (generatorMatch && generatorMatch[1]) {
    const gen = generatorMatch[1].trim();
    if (/wordpress/i.test(gen)) {
      const wpVer = gen.match(/wordpress\s*([\d.]+)/i)?.[1] || null;
      addIndicator(platforms, 'WordPress', `meta generator: ${gen}`, wpVer);
      addIndicator(languages, 'PHP', 'WordPress platform indicator');
    } else if (/drupal/i.test(gen)) {
      addIndicator(platforms, 'Drupal', `meta generator: ${gen}`);
    } else if (/astro/i.test(gen)) {
      addIndicator(frameworks, 'Astro', `meta generator: ${gen}`);
    } else {
      addIndicator(platforms, gen, 'meta generator tag');
    }
  }

  if (bodySample.includes('__NEXT_DATA__') || /\/_next\/static\//i.test(bodySample)) {
    addIndicator(frameworks, 'Next.js', '__NEXT_DATA__ / _next/static markup');
  }
  if (bodySample.includes('__NUXT__') || /\/_nuxt\//i.test(bodySample)) {
    addIndicator(frameworks, 'Nuxt.js', '__NUXT__ / _nuxt markup');
  }
  if (/wp-content\/|wp-includes\//i.test(bodySample)) {
    addIndicator(platforms, 'WordPress', 'wp-content / wp-includes paths');
  }
  if (/ng-version=["']([^"']+)["']/i.test(bodySample)) {
    const ngVer = bodySample.match(/ng-version=["']([^"']+)["']/i)?.[1] || null;
    addIndicator(frameworks, 'Angular', 'ng-version attribute', ngVer);
  }
  if (/data-reactroot|__REACT_DEVTOOLS/i.test(bodySample)) {
    addIndicator(frameworks, 'React', 'React DOM attribute indicator');
  }

  const jqueryMatch = bodySample.match(/jquery[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i);
  if (jqueryMatch) {
    const jqVer = jqueryMatch[1];
    const outdated = compareSemver(jqVer, 3, 5) ? `jQuery ${jqVer} is below 3.5.0 (known historical XSS fixes in 3.5+)` : null;
    addIndicator(frameworks, 'jQuery', `Script reference: ${jqueryMatch[0]}`, jqVer, outdated);
  }

  return {
    webServer,
    frameworks,
    languages,
    cdn,
    platforms,
    exposedVersions,
    disclaimer: 'Detected indicators distinguish direct HTTP/HTML evidence from inferred assumptions and do not guarantee exact backend software or confirmed CVEs.',
  };
}

module.exports = { detectTechnologies };

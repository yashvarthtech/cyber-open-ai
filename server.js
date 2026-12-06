const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const { auditSite, deepDomainAnalysis } = require('./lib/analyzer');
const {
  toolsCatalog,
  toolsBySlug,
  features,
  useCases,
  comparisons,
  articles
} = require('./lib/data');
const {
  applySecurityHeaders,
  ensureCsrfCookie,
  verifyCsrfRequest,
  readJsonBodyStrict,
  validateExternalTargetUrl
} = require('./lib/security');
const {
  readWorkspace,
  recordAuditHistory,
  addMonitoredSite,
  removeMonitoredSite,
  addTrackedKeyword,
  removeTrackedKeyword,
  updateBrandSettings
} = require('./lib/storage');
const {
  renderHomePage,
  renderToolsDirectory,
  renderToolPage,
  renderAuditPage,
  renderDeepAnalysisPage,
  renderLlmVisibilityPage,
  renderKeywordToolsPage,
  renderBacklinksPage,
  renderMonitoringPage,
  renderWhiteLabelPage,
  renderPricingPage,
  renderFeaturePage,
  renderUseCasePage,
  renderComparisonPage,
  renderArticlesList,
  renderArticlePage,
  renderStaticPage
} = require('./lib/templates');

const PORT = Number(process.env.PORT || 3500);
const PUBLIC_DIR = path.resolve(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff'
};

function sendJson(res, status, obj) {
  applySecurityHeaders(res, { isHtml: false, noStore: true });
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

function sendHtml(res, status, html) {
  applySecurityHeaders(res, { isHtml: true, noStore: true });
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function serveStaticFile(res, relPath) {
  if (!relPath || relPath.includes('\0') || relPath.includes('..')) return false;
  const cleanRel = relPath.replace(/^\/+/, '');
  if (cleanRel.split('/').some((seg) => seg.startsWith('.'))) return false;
  const resolved = path.resolve(PUBLIC_DIR, cleanRel);
  if (!resolved.startsWith(PUBLIC_DIR + path.sep)) return false;
  const ext = path.extname(resolved).toLowerCase();
  if (!MIME_TYPES[ext]) return false;

  try {
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) return false;
    applySecurityHeaders(res, { isHtml: false, isAsset: true });
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] });
    fs.createReadStream(resolved).pipe(res);
    return true;
  } catch {
    return false;
  }
}

function auditToCsv(audit) {
  const header = ['Category', 'Check', 'Status', 'Impact', 'Message', 'Fix'].join(',');
  const escCsv = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const rows = audit.checks.map((c) =>
    [c.category, c.title, c.status, c.impact, c.message, c.fix].map(escCsv).join(',')
  );
  return [header, ...rows].join('\n');
}

const server = http.createServer(async (req, res) => {
  try {
    if (!req.url || req.url.length > 2048) {
      return sendJson(res, 414, { error: 'Request URI too long' });
    }

    const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;

    if (req.method === 'GET' && (pathname === '/favicon.ico' || pathname === '/favicon.svg')) {
      if (serveStaticFile(res, 'favicon.svg')) return;
    }

    if (req.method === 'GET' && pathname.startsWith('/')) {
      const staticCandidate = pathname.slice(1);
      if (
        staticCandidate &&
        (staticCandidate.startsWith('css/') ||
          staticCandidate.startsWith('js/') ||
          staticCandidate.startsWith('fonts/') ||
          staticCandidate.startsWith('images/') ||
          staticCandidate.startsWith('_astro/') ||
          /\.(svg|png|jpg|jpeg|webp|woff2|woff|css|js)$/i.test(staticCandidate))
      ) {
        if (serveStaticFile(res, staticCandidate)) return;
      }
    }

    // --- API Routes (100% Free, Zero Paywalls) ---
    if (pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, freeMode: true, toolsCount: toolsCatalog.length });
    }

    if (pathname === '/api/csrf' && req.method === 'GET') {
      const token = ensureCsrfCookie(req, res);
      return sendJson(res, 200, { csrfToken: token });
    }

    if (pathname === '/api/tools' && req.method === 'GET') {
      return sendJson(res, 200, { count: toolsCatalog.length, tools: toolsCatalog });
    }

    if (pathname === '/api/audit') {
      if (req.method === 'GET') {
        const target = parsedUrl.searchParams.get('url') || 'example.com';
        const format = parsedUrl.searchParams.get('format') || 'json';
        const audit = await auditSite(target);
        recordAuditHistory(audit);
        if (format === 'csv') {
          applySecurityHeaders(res, { isHtml: false, noStore: true });
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': `attachment; filename="${audit.domain}-seo-audit.csv"`
          });
          return res.end(auditToCsv(audit));
        }
        return sendJson(res, 200, audit);
      }

      if (req.method === 'POST') {
        const csrf = verifyCsrfRequest(req);
        if (!csrf.ok) return sendJson(res, 403, { error: 'Security validation failed (CSRF).' });
        const body = await readJsonBodyStrict(req);
        const audit = await auditSite(body.url || '');
        recordAuditHistory(audit);
        if (body.competitorUrl) {
          const comp = await auditSite(body.competitorUrl);
          return sendJson(res, 200, { ...audit, competitor: comp });
        }
        return sendJson(res, 200, audit);
      }
    }

    if (pathname === '/api/deep-audit' && req.method === 'POST') {
      const csrf = verifyCsrfRequest(req);
      if (!csrf.ok) return sendJson(res, 403, { error: 'Security validation failed (CSRF).' });
      const body = await readJsonBodyStrict(req);
      const result = await deepDomainAnalysis(body.url || '');
      return sendJson(res, 200, result);
    }

    if (pathname === '/api/workspace' && req.method === 'GET') {
      return sendJson(res, 200, readWorkspace());
    }

    if (pathname === '/api/workspace/sites') {
      const csrf = verifyCsrfRequest(req);
      if (!csrf.ok) return sendJson(res, 403, { error: 'Security validation failed (CSRF).' });
      const body = await readJsonBodyStrict(req);
      if (req.method === 'POST') {
        const valid = await validateExternalTargetUrl(body.url || '');
        if (!valid.ok) return sendJson(res, 400, { error: valid.error });
        const audit = await auditSite(valid.url);
        const sites = addMonitoredSite(valid.url, audit.domain, audit);
        return sendJson(res, 201, { sites });
      }
      if (req.method === 'DELETE') {
        const sites = removeMonitoredSite(String(body.domain || '').toLowerCase());
        return sendJson(res, 200, { sites });
      }
    }

    if (pathname === '/api/workspace/keywords') {
      const csrf = verifyCsrfRequest(req);
      if (!csrf.ok) return sendJson(res, 403, { error: 'Security validation failed (CSRF).' });
      const body = await readJsonBodyStrict(req);
      if (req.method === 'POST') {
        const keywords = addTrackedKeyword(String(body.domain || 'example.com').toLowerCase(), body.keyword);
        return sendJson(res, 201, { keywords });
      }
      if (req.method === 'DELETE') {
        const keywords = removeTrackedKeyword(String(body.domain || '').toLowerCase(), body.keyword);
        return sendJson(res, 200, { keywords });
      }
    }

    if (pathname === '/api/workspace/brand' && req.method === 'POST') {
      const csrf = verifyCsrfRequest(req);
      if (!csrf.ok) return sendJson(res, 403, { error: 'Security validation failed (CSRF).' });
      const body = await readJsonBodyStrict(req);
      const brand = updateBrandSettings(body);
      return sendJson(res, 200, { brand });
    }

    // --- HTML Routes ---
    ensureCsrfCookie(req, res);

    if (req.method !== 'GET') {
      return sendJson(res, 405, { error: 'Method not allowed' });
    }

    if (pathname === '/' || pathname === '') {
      return sendHtml(res, 200, renderHomePage());
    }
    if (pathname === '/tools') {
      return sendHtml(res, 200, renderToolsDirectory());
    }
    if (pathname.startsWith('/tools/')) {
      const slug = pathname.slice('/tools/'.length).replace(/\/+$/, '');
      const tool = toolsBySlug[slug];
      if (!tool) return sendHtml(res, 404, renderStaticPage('Tool Not Found', 'Explore all 61 free SEO tools.', ['Visit /tools to browse every free check.']));
      return sendHtml(res, 200, renderToolPage(tool));
    }

    if (pathname.startsWith('/seo-audit/')) {
      const rest = pathname.slice('/seo-audit/'.length).replace(/\/+$/, '');
      const parts = rest.split('/').filter(Boolean).map(decodeURIComponent);
      let focusedToolSlug = '';
      let domainArg = parts[0] || 'example.com';
      if (parts.length >= 2) {
        focusedToolSlug = parts[0];
        domainArg = parts.slice(1).join('/');
      }
      const ws = readWorkspace();
      const audit = await auditSite(domainArg);
      recordAuditHistory(audit);
      const compArg = parsedUrl.searchParams.get('competitor');
      const competitorAudit = compArg ? await auditSite(compArg) : null;
      return sendHtml(res, 200, renderAuditPage(audit, competitorAudit, focusedToolSlug, ws.brand));
    }

    if (pathname.startsWith('/report/whitelabel/')) {
      const domainArg = decodeURIComponent(pathname.slice('/report/whitelabel/'.length).replace(/\/+$/, '') || 'example.com');
      const ws = readWorkspace();
      const audit = await auditSite(domainArg);
      return sendHtml(res, 200, renderWhiteLabelPage(audit, ws.brand));
    }

    if (pathname === '/deep-analysis') {
      return sendHtml(res, 200, renderDeepAnalysisPage(readWorkspace()));
    }
    if (pathname === '/llm-visibility') {
      return sendHtml(res, 200, renderLlmVisibilityPage());
    }
    if (pathname === '/keyword-tools') {
      return sendHtml(res, 200, renderKeywordToolsPage(readWorkspace()));
    }
    if (pathname === '/backlinks') {
      return sendHtml(res, 200, renderBacklinksPage());
    }
    if (pathname === '/monitoring' || pathname === '/dashboard') {
      return sendHtml(res, 200, renderMonitoringPage(readWorkspace()));
    }
    if (pathname === '/pricing') {
      return sendHtml(res, 200, renderPricingPage());
    }

    if (pathname.startsWith('/features/')) {
      const slug = pathname.slice('/features/'.length).replace(/\/+$/, '');
      const feat = features[slug];
      if (!feat) return sendHtml(res, 404, renderStaticPage('Feature Not Found', 'Explore all free features.', ['Everything is unlocked at $0.']));
      return sendHtml(res, 200, renderFeaturePage(feat));
    }

    if (pathname.startsWith('/use-cases/')) {
      const slug = pathname.slice('/use-cases/'.length).replace(/\/+$/, '');
      const uc = useCases[slug];
      if (!uc) return sendHtml(res, 404, renderStaticPage('Use Case Not Found', 'Explore SEO Site Checkup Free.', ['All tools are free.']));
      return sendHtml(res, 200, renderUseCasePage(uc));
    }

    if (pathname.startsWith('/comparisons/')) {
      const slug = pathname.slice('/comparisons/'.length).replace(/\/+$/, '');
      const comp = comparisons[slug];
      if (!comp) return sendHtml(res, 404, renderStaticPage('Comparison Not Found', 'Compare SEO Site Checkup Free.', ['Everything is $0 forever.']));
      return sendHtml(res, 200, renderComparisonPage(comp));
    }

    if (pathname === '/articles/categories') {
      return sendHtml(res, 200, renderArticlesList());
    }
    if (pathname.startsWith('/articles/')) {
      const slug = pathname.slice('/articles/'.length).replace(/\/+$/, '');
      const art = articles.find((a) => a.slug === slug);
      if (!art) return sendHtml(res, 404, renderStaticPage('Article Not Found', 'Browse all SEO & AI Search articles.', ['Visit /articles/categories for all guides.']));
      return sendHtml(res, 200, renderArticlePage(art));
    }

    if (pathname === '/about') {
      return sendHtml(res, 200, renderStaticPage('About SEO Site Checkup Free', 'Every SEO & AI Search optimization tool unlocked at $0.', [
        'SEO Site Checkup Free gives marketers, agencies, developers, and site owners unrestricted access to all 61 technical SEO checks, AI & LLM visibility diagnostics, deep domain crawling, keyword tracking, backlink signals, and white-label PDF/JSON/CSV reports.',
        'Nothing is paid and nothing is gated behind daily cooldowns or credit cards.'
      ]));
    }
    if (pathname === '/faq') {
      return sendHtml(res, 200, renderStaticPage('Frequently Asked Questions', 'All tools and Pro features are 100% free forever.', [
        'Are there any paid plans? No — every single feature is unlocked at $0.',
        'Are there daily scan limits? No — run unlimited audits and competitor comparisons anytime.'
      ]));
    }
    if (pathname === '/contact' || pathname === '/services' || pathname === '/seo-checkups') {
      return sendHtml(res, 200, renderStaticPage('All Tools Included Free', 'Run any audit or deep domain crawl immediately with zero sign-up.', [
        'Use the Instant Audit bar, browse all 61 tools at /tools, or open the Deep Domain Analysis crawler at /deep-analysis.'
      ]));
    }
    if (pathname === '/privacy-policy' || pathname === '/terms-of-service' || pathname === '/refund-policy') {
      return sendHtml(res, 200, renderStaticPage('100% Free & Privacy-First Policy', 'No subscriptions, no billing, no third-party ad trackers.', [
        'Because nothing is paid on SEO Site Checkup Free, there are no subscriptions, charges, or cancellation hoops. Workspace domains, keywords, and white-label branding are stored locally in your data directory.'
      ]));
    }

    return sendHtml(res, 404, renderStaticPage('Page Not Found', 'The requested page does not exist.', ['Visit the homepage or /tools to start a free SEO checkup.']));
  } catch (err) {
    const status = err.statusCode || 500;
    if (req.url?.startsWith('/api/')) {
      return sendJson(res, status, { error: err.message || 'Internal server error' });
    }
    return sendHtml(res, status, renderStaticPage('Audit Notice', err.message || 'Unable to analyze target URL.', [
      'Make sure the target domain is a valid public website (for example, example.com) and try again.'
    ]));
  }
});

server.listen(PORT, () => {
  console.log(`SEO Site Checkup Free listening on http://127.0.0.1:${PORT}`);
});

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const AVG_TOKENS_PER_MCP_SERVER = 2200;
const SKIP_DIRS = new Set(['node_modules', '.git', '.vibeship-remediation', 'dist', 'out', 'coverage']);
const BROAD_FS_ARGS = new Set(['/', '/*', 'c:\\', 'c:/', 'c:\\\\', '~', '/etc', '/users', 'c:\\users']);

const SECRET_PATTERNS = [
  { name: 'Anthropic API Key', re: /\bsk-ant-[A-Za-z0-9_-]{12,}/g },
  { name: 'OpenAI API Key', re: /\bsk-(?:proj|live|test)-[A-Za-z0-9_-]{12,}/g },
  { name: 'Supabase Secret Token', re: /\bsbp_[A-Za-z0-9]{12,}/g },
  { name: 'Supabase Service Role JWT', re: /eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{6,}/g },
  { name: 'GitHub PAT', re: /\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{12,}/g },
  { name: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Slack Bot Token', re: /\bxoxb-[0-9-]{10,}[A-Za-z0-9-]{6,}/g },
  { name: 'Postgres Password URI', re: /postgres(?:ql)?:\/\/[^:\s"']+:[^@\s"']+@/gi },
  { name: 'Hardcoded Service Role Key', re: /SUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*['"]?[A-Za-z0-9._-]{10,}/gi },
];

const PLACEHOLDER_HINT = /(?:your[_-]?key|placeholder|example|dummy|sample|changeme|xxx+)/i;

function estimateTokens(txt) {
  return Math.ceil(String(txt || '').length / 4);
}

function collectTargetFiles(rootDir, maxFiles = 200) {
  const buckets = { sqlFiles: [], claudeFiles: [], mcpFiles: [], envFiles: [] };
  let totalSeen = 0;

  function walk(dir) {
    if (totalSeen >= maxFiles || !fs.existsSync(dir)) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (totalSeen >= maxFiles) break;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) walk(full);
        continue;
      }
      totalSeen++;
      const lower = ent.name.toLowerCase();
      if (lower.endsWith('.sql')) buckets.sqlFiles.push(full);
      else if (lower === 'claude.md' || lower === '.cursorrules' || lower === 'agents.md') buckets.claudeFiles.push(full);
      else if (lower === '.mcp.json' || lower === 'mcp.json' || lower === 'claude_desktop_config.json') buckets.mcpFiles.push(full);
      else if (lower === '.env' || lower.startsWith('.env.')) buckets.envFiles.push(full);
    }
  }

  walk(rootDir);
  return buckets;
}

function scanSqlContent(sqlText, filePath, findings, tablesOut) {
  const sql = String(sqlText || '');
  const createRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/gi;
  const tableNames = [];
  let m;
  while ((m = createRe.exec(sql)) !== null) {
    const tbl = m[1].replace(/"/g, '');
    if (!tableNames.includes(tbl)) tableNames.push(tbl);
  }

  for (const tbl of tableNames) {
    const escaped = tbl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const shortName = tbl.split('.').pop();
    const shortEsc = shortName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const rlsRe = new RegExp(`ALTER\\s+TABLE\\s+(?:"?${escaped}"?|"?[a-zA-Z0-9_]+\\.${shortEsc}"?|${shortEsc})\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`, 'i');
    const wildcardRe = new RegExp(`CREATE\\s+POLICY[\\s\\S]{0,220}?ON\\s+(?:"?${escaped}"?|${shortEsc})[\\s\\S]{0,220}?(USING|WITH\\s+CHECK)\\s*\\(\\s*true\\s*\\)`, 'i');
    const anonGrantRe = new RegExp(`GRANT\\s+ALL\\s+ON\\s+(?:TABLE\\s+)?(?:"?${escaped}"?|${shortEsc})\\s+TO\\s+(anon|public)\\b`, 'i');

    const hasRls = rlsRe.test(sql);
    const hasWildcard = wildcardRe.test(sql);
    const hasAnonGrant = anonGrantRe.test(sql);

    if (!hasRls) {
      findings.push({
        severity: 'HIGH',
        domain: 'Supabase RLS',
        code: 'RLS_DISABLED',
        filePath,
        target: tbl,
        detail: `Table "${tbl}" lacks ALTER TABLE ... ENABLE ROW LEVEL SECURITY.`,
      });
    }
    if (hasWildcard) {
      findings.push({
        severity: 'HIGH',
        domain: 'Supabase RLS',
        code: 'WILDCARD_USING_TRUE',
        filePath,
        target: tbl,
        detail: `Table "${tbl}" defines wide-open USING (true) / WITH CHECK (true) policy.`,
      });
    }
    if (hasAnonGrant) {
      findings.push({
        severity: 'HIGH',
        domain: 'Supabase RLS',
        code: 'ANON_ALL_GRANT',
        filePath,
        target: tbl,
        detail: `Table "${tbl}" executes GRANT ALL ... TO anon/public.`,
      });
    }
    tablesOut.push({ table: tbl, filePath, hasRls, hasWildcard, hasAnonGrant, unsafe: !hasRls || hasWildcard || hasAnonGrant });
  }
}

function scanSecretsInText(text, filePath, domain, findings) {
  const src = String(text || '');
  const lines = src.split(/\r?\n/);
  lines.forEach((ln, idx) => {
    for (const pat of SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      const m = pat.re.exec(ln);
      if (m && !PLACEHOLDER_HINT.test(m[0])) {
        findings.push({
          severity: 'HIGH',
          domain,
          code: 'SECRET_EXPOSURE',
          filePath,
          line: idx + 1,
          target: pat.name,
          detail: `${pat.name} exposed at line ${idx + 1} (${m[0].slice(0, 6)}***REDACTED***).`,
        });
      }
    }
  });
}

function buildSlimClaudeMd(rawText) {
  const lines = String(rawText || '').split(/\r?\n/);
  const out = [];
  let inCode = false;
  let codeLines = 0;
  for (const ln of lines) {
    if (/^```/.test(ln.trim())) {
      inCode = !inCode;
      codeLines = 0;
      out.push(ln);
      continue;
    }
    if (inCode) {
      codeLines++;
      if (codeLines <= 4) out.push(ln);
      else if (codeLines === 5) out.push('# ... [trimmed verbose log bloat by VibeShip Guard] ...');
      continue;
    }
    if (SECRET_PATTERNS.some((p) => { p.re.lastIndex = 0; return p.re.test(ln) && !PLACEHOLDER_HINT.test(ln); })) {
      out.push('- Keep secrets strictly inside git-ignored .env.local (stripped by VibeShip Guard)');
      continue;
    }
    if (ln.trim() === '' && out.length > 0 && out[out.length - 1] === '') continue;
    out.push(ln);
  }
  return out.join('\n').trim();
}

function scanWorkspaceDirectory(rootDir) {
  const files = collectTargetFiles(rootDir);
  const findings = [];
  const tables = [];
  const servers = [];

  let totalClaudeTokens = 0;
  let totalSlimClaudeTokens = 0;
  let primaryClaudeRaw = '';

  for (const f of files.sqlFiles) {
    const sql = fs.readFileSync(f, 'utf8');
    scanSqlContent(sql, f, findings, tables);
  }

  for (const f of files.claudeFiles) {
    const txt = fs.readFileSync(f, 'utf8');
    if (!primaryClaudeRaw) primaryClaudeRaw = txt;
    totalClaudeTokens += estimateTokens(txt);
    totalSlimClaudeTokens += estimateTokens(buildSlimClaudeMd(txt));
    scanSecretsInText(txt, f, 'Context Secrets', findings);
    if (estimateTokens(txt) > 1500) {
      findings.push({
        severity: 'WARN',
        domain: 'Ghost Token Tax',
        code: 'BLOATED_CLAUDE_CONTEXT',
        filePath: f,
        target: path.basename(f),
        detail: `${path.basename(f)} injects ~${estimateTokens(txt)} tokens per turn (>1,500 budget). Trim trace logs.`,
      });
    }
  }

  for (const f of files.envFiles) {
    const txt = fs.readFileSync(f, 'utf8');
    scanSecretsInText(txt, f, '.env Credential Risk', findings);
  }

  for (const f of files.mcpFiles) {
    const txt = fs.readFileSync(f, 'utf8');
    scanSecretsInText(txt, f, 'MCP Env Secret', findings);
    try {
      const parsed = JSON.parse(txt);
      const srvs = parsed?.mcpServers || {};
      for (const [srvName, cfg] of Object.entries(srvs)) {
        const args = Array.isArray(cfg?.args) ? cfg.args.map(String) : [];
        const url = String(cfg?.url || '');
        if (args.some((a) => BROAD_FS_ARGS.has(a.toLowerCase()))) {
          findings.push({
            severity: 'HIGH',
            domain: 'MCP Scope',
            code: 'BROAD_FILESYSTEM_ROOT',
            filePath: f,
            target: srvName,
            detail: `MCP server "${srvName}" mounts overly broad filesystem root ("/" or "C:\\").`,
          });
        }
        if (url && /^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(url)) {
          findings.push({
            severity: 'HIGH',
            domain: 'MCP Transport',
            code: 'INSECURE_HTTP_OR_SSRF',
            filePath: f,
            target: srvName,
            detail: `MCP server "${srvName}" targets non-HTTPS / SSRF endpoint "${url}".`,
          });
        }
        servers.push({ name: srvName, filePath: f, estTokens: AVG_TOKENS_PER_MCP_SERVER });
      }
    } catch (err) {
      findings.push({
        severity: 'WARN',
        domain: 'MCP Config',
        code: 'MALFORMED_MCP_JSON',
        filePath: f,
        target: path.basename(f),
        detail: err instanceof Error ? err.message : 'Invalid JSON syntax.',
      });
    }
  }

  const idleMcpTokens = servers.length * AVG_TOKENS_PER_MCP_SERVER;
  if (servers.length >= 4) {
    findings.push({
      severity: 'WARN',
      domain: 'Ghost Token Tax',
      code: 'IDLE_MCP_SCHEMA_BLOAT',
      filePath: files.mcpFiles[0] || rootDir,
      target: `${servers.length} MCP Servers`,
      detail: `${servers.length} active MCP servers add ~${idleMcpTokens} idle tool-schema tokens on every turn.`,
    });
  }

  const wastedTokensPerTurn = idleMcpTokens + Math.max(0, totalClaudeTokens - totalSlimClaudeTokens);
  const monthlyWastedTokens = wastedTokensPerTurn * 60 * 22;
  const monthlyWasteUsd = Math.round((monthlyWastedTokens / 1_000_000) * 3.0 * 100) / 100;

  return {
    rootDir,
    scannedCounts: {
      sqlFiles: files.sqlFiles.length,
      claudeFiles: files.claudeFiles.length,
      mcpFiles: files.mcpFiles.length,
      envFiles: files.envFiles.length,
    },
    tables,
    servers,
    findings,
    primaryClaudeRaw,
    metrics: {
      totalFindings: findings.length,
      highCount: findings.filter((x) => x.severity === 'HIGH').length,
      warnCount: findings.filter((x) => x.severity === 'WARN').length,
      claudeTokens: totalClaudeTokens,
      slimClaudeTokens: totalSlimClaudeTokens,
      idleMcpTokens,
      monthlyWasteUsd,
    },
  };
}

function buildProRemediationBundle(audit) {
  const sqlLines = [
    '-- VibeShip Guard Pro — Hardened Supabase / Postgres RLS Migration',
    '-- Generated 100% offline. Verify owner columns (id vs user_id) before applying.',
    '',
  ];
  if (audit.tables.length === 0) {
    sqlLines.push('-- No CREATE TABLE statements found during workspace scan.');
  } else {
    for (const t of audit.tables) {
      const ownerCol = t.table.toLowerCase().includes('users') ? 'id' : 'user_id';
      const safeName = t.table.replace(/[^a-z0-9_]/gi, '_');
      sqlLines.push(`-- Table: ${t.table}`);
      sqlLines.push(`REVOKE ALL ON TABLE ${t.table} FROM anon, public;`);
      sqlLines.push(`ALTER TABLE ${t.table} ENABLE ROW LEVEL SECURITY;`);
      sqlLines.push(`DROP POLICY IF EXISTS "allow_all_temp" ON ${t.table};`);
      sqlLines.push(`CREATE POLICY "owner_isolation_${safeName}" ON ${t.table}`);
      sqlLines.push('  FOR ALL TO authenticated');
      sqlLines.push(`  USING ((SELECT auth.uid()) = ${ownerCol})`);
      sqlLines.push(`  WITH CHECK ((SELECT auth.uid()) = ${ownerCol});`);
      sqlLines.push('');
    }
  }

  const slimClaude = buildSlimClaudeMd(audit.primaryClaudeRaw || '# Project Context\n- Run tests before commit.\n');

  const hookScript = [
    '#!/usr/bin/env bash',
    '# VibeShip Guard Pro — PreToolUse Secret Exfiltration & Destructive Command Guard',
    'set -euo pipefail',
    'INPUT=$(cat)',
    'CMD=$(printf "%s" "$INPUT" | node -e "const d=JSON.parse(require(\'fs\').readFileSync(0,\'utf8\'));process.stdout.write((d.tool_input&&d.tool_input.command)||\'\')")',
    '',
    'if printf "%s" "$CMD" | grep -Eqi "(SUPABASE_SERVICE_ROLE|sk-ant-|sk-proj-|sbp_|ghp_|xoxb-|AKIA[0-9A-Z]{16}|169\\.254\\.169\\.254|rm -rf /|git push.*--force)"; then',
    '  echo "Blocked by VibeShip Guard: secret exfiltration or destructive command pattern detected." >&2',
    '  exit 2',
    'fi',
    'exit 0',
  ].join('\n');

  const settingsJson = JSON.stringify({
    hooks: {
      PreToolUse: [
        {
          matcher: 'Bash',
          hooks: [
            { type: 'command', command: 'bash .claude/hooks/block-secret-exfil.sh', timeout: 10 },
          ],
        },
      ],
    },
  }, null, 2);

  const reportLines = [
    '# VibeShip Guard Workspace Security & Token Audit Report',
    '',
    `- Workspace: \`${audit.rootDir}\``,
    `- High-Severity Findings: **${audit.metrics.highCount}**`,
    `- Warnings: **${audit.metrics.warnCount}**`,
    `- Estimated Ghost Token Waste: **$${audit.metrics.monthlyWasteUsd.toFixed(2)} / month** (est. Sonnet rate)`,
    '',
    '## Findings Summary',
    '',
    '| Severity | Domain | Code | Target | Detail |',
    '|---|---|---|---|---|',
    ...audit.findings.map((f) => `| ${f.severity} | ${f.domain} | ${f.code} | ${f.target} | ${f.detail.replace(/\|/g, '/')} |`),
  ];

  return {
    'hardened_rls_migration.sql': sqlLines.join('\n'),
    'CLAUDE.slim.md': slimClaude,
    '.claude/hooks/block-secret-exfil.sh': hookScript,
    '.claude/settings.hooks.json': settingsJson,
    'VIBESHIP_AUDIT_REPORT.md': reportLines.join('\n'),
  };
}

module.exports = {
  AVG_TOKENS_PER_MCP_SERVER,
  estimateTokens,
  scanWorkspaceDirectory,
  buildProRemediationBundle,
  buildSlimClaudeMd,
};

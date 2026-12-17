import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { buildProRemediationBundle, scanWorkspaceDirectory } = require('../src/auditEngine');
const { verifyOfflineLicenseKey } = require('../src/licenseVerifier');

function makeSyntheticSignedKey(family, payload, privKey, overrideSig = false) {
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.sign(null, Buffer.from(`${family}.${payloadB64}`, 'utf8'), privKey);
  let sigB64 = sig.toString('base64url');
  if (overrideSig) {
    sigB64 = (sigB64[0] === 'A' ? 'B' : 'A') + sigB64.slice(1);
  }
  return `${family}.${payloadB64}.${sigB64}`;
}

test('verifyOfflineLicenseKey verifies VB1 and BP1 Ed25519 keys, rejects expired, wrong family, and tampered', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const derPub = publicKey.export({ type: 'spki', format: 'der' });
  const rawPubHex = derPub.subarray(derPub.length - 32).toString('hex');

  const vb1 = makeSyntheticSignedKey('VB1', { id: 'ord_1', tier: 'LIFETIME', holder: 'dev@acme.com', exp: 'PERP' }, privateKey);
  const resVb1 = verifyOfflineLicenseKey(vb1, { publicKeyHex: rawPubHex });
  assert.equal(resVb1.valid, true);
  assert.equal(resVb1.tier, 'PRO');
  assert.equal(resVb1.family, 'VB1');
  assert.equal(resVb1.productId, 'prod_4jslo9QjLAJehF1jED0zLv');

  const bp1 = makeSyntheticSignedKey('BP1', { id: 'ord_2', tier: 'AGENCY', holder: 'cto@firm.com', exp: 'PERP' }, privateKey);
  const resBp1 = verifyOfflineLicenseKey(bp1, { publicKeyHex: rawPubHex });
  assert.equal(resBp1.valid, true);
  assert.equal(resBp1.family, 'BP1');
  assert.equal(resBp1.productId, 'prod_4IW32tBICwiOF5P6j1QdEG');

  const tampered = makeSyntheticSignedKey('VB1', { id: 'ord_1', tier: 'LIFETIME', holder: 'dev@acme.com', exp: 'PERP' }, privateKey, true);
  assert.equal(verifyOfflineLicenseKey(tampered, { publicKeyHex: rawPubHex }).valid, false);

  const wrongFamily = makeSyntheticSignedKey('XX1', { id: 'ord_3', tier: 'LIFETIME', holder: 'x@y.com', exp: 'PERP' }, privateKey);
  assert.equal(verifyOfflineLicenseKey(wrongFamily, { publicKeyHex: rawPubHex }).valid, false);

  const expired = makeSyntheticSignedKey('VB1', { id: 'ord_4', tier: 'MONTHLY', holder: 'x@y.com', exp: '2026-01-01' }, privateKey);
  assert.equal(verifyOfflineLicenseKey(expired, { publicKeyHex: rawPubHex, todayIso: '2026-12-17' }).valid, false);
});

test('scanWorkspaceDirectory catches Supabase RLS USING(true), broad MCP root, env secret, CLAUDE bloat & emits Pro fixes', () => {
  const tmpWs = fs.mkdtempSync(path.resolve('.tmp-ws-scan-'));
  try {
    fs.writeFileSync(path.join(tmpWs, 'schema.sql'), `
      CREATE TABLE public.users (id uuid PRIMARY KEY, email text);
      CREATE POLICY "allow_all_temp" ON public.users FOR ALL USING (true);
      GRANT ALL ON TABLE public.users TO anon;
    `, 'utf8');

    fs.writeFileSync(path.join(tmpWs, 'CLAUDE.md'), '# Context\n```\n' + Array(12).fill('verbose trace log line').join('\n') + '\n```\nSUPABASE_SERVICE_ROLE_KEY=supersecretkeyvalue12345\n', 'utf8');
    fs.writeFileSync(path.join(tmpWs, '.mcp.json'), JSON.stringify({
      mcpServers: {
        fs: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@2026.8.31', '/'] },
        db: { url: 'http://169.254.169.254/latest/meta-data/' },
      },
    }), 'utf8');

    const audit = scanWorkspaceDirectory(tmpWs);
    const codes = audit.findings.map((f) => f.code);
    assert.ok(codes.includes('RLS_DISABLED'));
    assert.ok(codes.includes('WILDCARD_USING_TRUE'));
    assert.ok(codes.includes('ANON_ALL_GRANT'));
    assert.ok(codes.includes('SECRET_EXPOSURE'));
    assert.ok(codes.includes('BROAD_FILESYSTEM_ROOT'));
    assert.ok(codes.includes('INSECURE_HTTP_OR_SSRF'));
    assert.ok(!JSON.stringify(audit.findings).includes('supersecretkeyvalue12345'));

    const proBundle = buildProRemediationBundle(audit);
    assert.ok(proBundle['hardened_rls_migration.sql'].includes('ENABLE ROW LEVEL SECURITY'));
    assert.ok(proBundle['hardened_rls_migration.sql'].includes('(SELECT auth.uid()) = id'));
    assert.ok(proBundle['CLAUDE.slim.md'].includes('trimmed verbose log bloat'));
    assert.ok(proBundle['.claude/hooks/block-secret-exfil.sh'].includes('SUPABASE_SERVICE_ROLE'));
    assert.ok(proBundle['VIBESHIP_AUDIT_REPORT.md'].includes('WILDCARD_USING_TRUE'));
  } finally {
    fs.rmSync(tmpWs, { recursive: true, force: true });
  }
});

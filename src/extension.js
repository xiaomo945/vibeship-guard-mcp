'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const { buildProRemediationBundle, scanWorkspaceDirectory } = require('./auditEngine');
const { verifyOfflineLicenseKey } = require('./licenseVerifier');

const LICENSE_SECRET_KEY = 'vibeshipGuard.offlineLicenseKey';
const PURCHASE_URL = 'https://tryouraitools.com/tools/vibecheck-rls-claude-audit/';

class AuditTreeItem extends vscode.TreeItem {
  constructor(label, description = '', collapsibleState = vscode.TreeItemCollapsibleState.None, command = undefined) {
    super(label, collapsibleState);
    this.description = description;
    this.command = command;
  }
}

class VibeShipTreeProvider {
  constructor() {
    this._onDidChangeTreeData = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChangeTreeData.event;
    this.lastAudit = null;
    this.licenseStatus = { valid: false, tier: 'FREE', family: null };
  }

  refresh(audit, licenseStatus) {
    this.lastAudit = audit;
    this.licenseStatus = licenseStatus;
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element) {
    return element;
  }

  getChildren(element) {
    if (element) return [];
    const items = [];
    const licLabel = this.licenseStatus?.valid
      ? `PRO UNLOCKED (${this.licenseStatus.family})`
      : 'FREE TIER (Activate VB1 / BP1)';
    items.push(
      new AuditTreeItem(
        `License: ${licLabel}`,
        this.licenseStatus?.valid ? this.licenseStatus.holder : 'Click to enter key',
        vscode.TreeItemCollapsibleState.None,
        { command: 'vibeshipGuard.activateLicense', title: 'Activate Offline License Key' }
      )
    );
    items.push(
      new AuditTreeItem(
        'Scan Workspace Now',
        'RLS + MCP + CLAUDE.md + .env',
        vscode.TreeItemCollapsibleState.None,
        { command: 'vibeshipGuard.scanWorkspace', title: 'Scan Workspace' }
      )
    );
    items.push(
      new AuditTreeItem(
        'Pro: Export Remediation Bundle',
        this.licenseStatus?.valid ? 'Writes .vibeship-remediation/' : 'Requires VB1/BP1 key',
        vscode.TreeItemCollapsibleState.None,
        { command: 'vibeshipGuard.exportProFixes', title: 'Export Pro Fixes' }
      )
    );

    if (this.lastAudit) {
      const m = this.lastAudit.metrics;
      items.push(new AuditTreeItem(`Findings: ${m.highCount} HIGH / ${m.warnCount} WARN`, `Est. waste $${m.monthlyWasteUsd}/mo`));
      for (const f of this.lastAudit.findings.slice(0, 25)) {
        const lineNum = Math.max(0, (f.line || 1) - 1);
        items.push(
          new AuditTreeItem(
            `[${f.severity}] ${f.code}`,
            `${f.target} — ${f.detail}`,
            vscode.TreeItemCollapsibleState.None,
            f.filePath && fs.existsSync(f.filePath)
              ? {
                  command: 'vscode.open',
                  title: 'Open Finding',
                  arguments: [vscode.Uri.file(f.filePath), { selection: new vscode.Range(lineNum, 0, lineNum, 0) }],
                }
              : undefined
          )
        );
      }
    }
    return items;
  }
}

async function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('vibeship-guard');
  const treeProvider = new VibeShipTreeProvider();
  vscode.window.registerTreeDataProvider('vibeshipGuardView', treeProvider);

  async function getCurrentLicense() {
    const raw = await context.secrets.get(LICENSE_SECRET_KEY);
    return verifyOfflineLicenseKey(raw || '');
  }

  function applyDiagnostics(audit) {
    diagnostics.clear();
    const grouped = new Map();
    for (const f of audit.findings) {
      if (!f.filePath || !fs.existsSync(f.filePath)) continue;
      const lineIdx = Math.max(0, (f.line || 1) - 1);
      const sev = f.severity === 'HIGH' ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
      const diag = new vscode.Diagnostic(new vscode.Range(lineIdx, 0, lineIdx, 80), `[VibeShip ${f.code}] ${f.detail}`, sev);
      const list = grouped.get(f.filePath) || [];
      list.push(diag);
      grouped.set(f.filePath, list);
    }
    for (const [fp, diags] of grouped.entries()) {
      diagnostics.set(vscode.Uri.file(fp), diags);
    }
  }

  async function runScan(showToast = true) {
    const folder = vscode.workspace.workspaceFolders?.[0]?.uri?.fsPath;
    const lic = await getCurrentLicense();
    if (!folder) {
      treeProvider.refresh(null, lic);
      if (showToast) vscode.window.showInformationMessage('VibeShip Guard: Open a workspace folder to scan.');
      return null;
    }
    const audit = scanWorkspaceDirectory(folder);
    applyDiagnostics(audit);
    treeProvider.refresh(audit, lic);
    if (showToast) {
      vscode.window.showInformationMessage(
        `VibeShip Guard: ${audit.metrics.highCount} HIGH, ${audit.metrics.warnCount} WARN findings (Est. ghost token tax: $${audit.metrics.monthlyWasteUsd}/mo).`
      );
    }
    return audit;
  }

  context.subscriptions.push(
    diagnostics,
    vscode.commands.registerCommand('vibeshipGuard.scanWorkspace', () => runScan(true)),
    vscode.commands.registerCommand('vibeshipGuard.activateLicense', async () => {
      const entered = await vscode.window.showInputBox({
        prompt: 'Paste your offline Ed25519 License Key (VB1.xxx.xxx or BP1.xxx.xxx)',
        placeHolder: 'VB1....',
        ignoreFocusOut: true,
      });
      if (!entered) return;
      const check = verifyOfflineLicenseKey(entered);
      if (!check.valid) {
        vscode.window.showErrorMessage(`VibeShip License Rejected: ${check.reason}`);
        return;
      }
      await context.secrets.store(LICENSE_SECRET_KEY, entered.trim());
      await runScan(false);
      vscode.window.showInformationMessage(`VibeShip Guard Pro Activated (${check.family}) for ${check.holder}!`);
    }),
    vscode.commands.registerCommand('vibeshipGuard.clearLicense', async () => {
      await context.secrets.delete(LICENSE_SECRET_KEY);
      await runScan(false);
      vscode.window.showInformationMessage('VibeShip Guard: Cleared saved license key.');
    }),
    vscode.commands.registerCommand('vibeshipGuard.exportProFixes', async () => {
      const lic = await getCurrentLicense();
      if (!lic.valid) {
        const pick = await vscode.window.showWarningMessage(
          'Exporting Hardened RLS SQL, Slim CLAUDE.md, and PreToolUse Hooks requires an offline VB1 ($49) or BP1 ($149) license key.',
          'Activate Key',
          'Get Offline Key'
        );
        if (pick === 'Activate Key') {
          await vscode.commands.executeCommand('vibeshipGuard.activateLicense');
        } else if (pick === 'Get Offline Key') {
          vscode.env.openExternal(vscode.Uri.parse(PURCHASE_URL));
        }
        return;
      }

      const folder = vscode.workspace.workspaceFolders?.[0]?.uri?.fsPath;
      if (!folder) {
        vscode.window.showErrorMessage('Open a workspace folder before exporting Pro remediation files.');
        return;
      }
      const audit = scanWorkspaceDirectory(folder);
      const bundle = buildProRemediationBundle(audit);
      const outRoot = path.join(folder, '.vibeship-remediation');
      for (const [relPath, content] of Object.entries(bundle)) {
        const abs = path.join(outRoot, relPath);
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        fs.writeFileSync(abs, content + '\n', 'utf8');
      }
      const reportDoc = await vscode.workspace.openTextDocument(path.join(outRoot, 'VIBESHIP_AUDIT_REPORT.md'));
      await vscode.window.showTextDocument(reportDoc);
      vscode.window.showInformationMessage(`VibeShip Pro: Exported 5 remediation files to .vibeship-remediation/`);
    })
  );

  await runScan(false);
}

function deactivate() {}

module.exports = { activate, deactivate };

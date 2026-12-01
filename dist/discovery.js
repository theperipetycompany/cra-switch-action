import { appendFile, mkdir, readdir, readFile, realpath, stat } from 'node:fs/promises';
import path from 'node:path';
                                                                                                          
import { ENISA_SRP_PORTAL_URL, LEGAL_DISCLAIMER, SCAN_LIMITS } from './core/types.js';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'target',
  '.venv',
  'venv',
  'vendor',
  '.cra-switch',
  '.next',
  'out',
]);

const SUPPORTED_BASENAMES                               = {
  'package-lock.json': 'package-lock.json',
  'pnpm-lock.yaml': 'pnpm-lock.yaml',
  'Cargo.lock': 'Cargo.lock',
  'go.sum': 'go.sum',
  'requirements.txt': 'requirements.txt',
  'poetry.lock': 'poetry.lock',
  'pom.xml': 'pom.xml',
};

export function detectSupportedLockfileKind(filePath        )                      {
  const base = path.basename(filePath);
  return SUPPORTED_BASENAMES[base] ?? null;
}

function isPathInside(rootDir        , candidatePath        )          {
  const rel = path.relative(rootDir, candidatePath);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function assertInsideRoot(rootDir        , candidatePath        )         {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedCandidate = path.resolve(resolvedRoot, candidatePath);
  if (!isPathInside(resolvedRoot, resolvedCandidate)) {
    throw new Error(`Lockfile path "${candidatePath}" escapes workspace root "${resolvedRoot}".`);
  }
  return resolvedCandidate;
}

async function assertRealpathInsideRoot(
  realRoot        ,
  candidatePath        ,
  displayLabel        ,
)                  {
  const realCandidate = await realpath(candidatePath);
  if (!isPathInside(realRoot, realCandidate)) {
    throw new Error(
      `Lockfile path "${displayLabel}" resolves via symlink outside workspace root "${realRoot}".`,
    );
  }
  return realCandidate;
}

async function walkForLockfiles(
  realRoot        ,
  currentDir        ,
  found          ,
  visitedDirs             ,
)                {
  if (found.length >= SCAN_LIMITS.maxLockfilesPerRepo) return;

  const realCurrent = await realpath(currentDir);
  if (!isPathInside(realRoot, realCurrent) || visitedDirs.has(realCurrent)) return;
  visitedDirs.add(realCurrent);

  const entries = await readdir(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (found.length >= SCAN_LIMITS.maxLockfilesPerRepo) break;
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      await walkForLockfiles(realRoot, fullPath, found, visitedDirs);
    } else if (entry.isFile()) {
      if (detectSupportedLockfileKind(entry.name)) {
        found.push(fullPath);
      }
    } else if (entry.isSymbolicLink()) {
      try {
        const realTarget = await realpath(fullPath);
        if (!isPathInside(realRoot, realTarget)) continue;
        const targetInfo = await stat(realTarget);
        if (targetInfo.isFile() && detectSupportedLockfileKind(entry.name)) {
          found.push(fullPath);
        }
      } catch {
        // Ignore broken symlinks during discovery
      }
    }
  }
}

export async function discoverLockfiles(
  rootDir        ,
  explicitPathsRaw         ,
)                           {
  const resolvedRoot = path.resolve(rootDir);
  const realRoot = await realpath(resolvedRoot);
  let targetFiles           = [];

  if (explicitPathsRaw && explicitPathsRaw.trim().length > 0) {
    const rawItems = explicitPathsRaw
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);

    for (const item of rawItems) {
      if (targetFiles.length >= SCAN_LIMITS.maxLockfilesPerRepo) {
        throw new Error(
          `Exceeded maximum lockfiles per repository (${SCAN_LIMITS.maxLockfilesPerRepo}).`,
        );
      }
      const abs = assertInsideRoot(resolvedRoot, item);
      targetFiles.push(abs);
    }
  } else {
    await walkForLockfiles(realRoot, resolvedRoot, targetFiles, new Set        ());
  }

  const inputs                  = [];
  for (const absPath of targetFiles) {
    const displayPath = path.relative(resolvedRoot, absPath).split(path.sep).join('/');
    const kind = detectSupportedLockfileKind(absPath);
    if (!kind) {
      throw new Error(`Unsupported lockfile type: ${displayPath}`);
    }
    const realTarget = await assertRealpathInsideRoot(realRoot, absPath, displayPath);
    const info = await stat(realTarget);
    if (!info.isFile()) {
      throw new Error(`Lockfile path "${displayPath}" is not a regular file.`);
    }
    if (info.size > SCAN_LIMITS.maxLockfileBytes) {
      throw new Error(
        `Lockfile "${displayPath}" exceeds max size (${info.size} > ${SCAN_LIMITS.maxLockfileBytes} bytes).`,
      );
    }
    const content = await readFile(realTarget, 'utf8');
    inputs.push({
      path: displayPath,
      kind,
      content,
    });
  }

  return inputs;
}

export async function readWorkspaceSbomFile(
  rootDir        ,
  sbomPathInput        ,
)                                                                     {
  const resolvedRoot = path.resolve(rootDir);
  const realRoot = await realpath(resolvedRoot);
  const absPath = assertInsideRoot(resolvedRoot, sbomPathInput);
  const displayPath = path.relative(resolvedRoot, absPath).split(path.sep).join('/');
  const realTarget = await assertRealpathInsideRoot(realRoot, absPath, displayPath);
  const info = await stat(realTarget);
  if (!info.isFile()) {
    throw new Error(`SBOM path "${displayPath}" is not a regular file.`);
  }
  if (info.size > SCAN_LIMITS.maxLockfileBytes) {
    throw new Error(
      `SBOM file "${displayPath}" exceeds max size (${info.size} > ${SCAN_LIMITS.maxLockfileBytes} bytes).`,
    );
  }
  const content = await readFile(realTarget, 'utf8');
  return { absPath: realTarget, displayPath, content };
}

export async function readOptionalCraVex(rootDir        )                         {
  const resolvedRoot = path.resolve(rootDir);
  const realRoot = await realpath(resolvedRoot);
  const vexPath = path.join(resolvedRoot, '.cra-vex.json');
  try {
    const realVex = await assertRealpathInsideRoot(realRoot, vexPath, '.cra-vex.json');
    const info = await stat(realVex);
    if (!info.isFile()) {
      throw new Error('.cra-vex.json is not a regular file.');
    }
    return await readFile(realVex, 'utf8');
  } catch (err) {
    const code = (err                                     )?.code;
    if (code === 'ENOENT') return null;
    throw err;
  }
}

export async function signHmacSha256Hex(secret        , payload        )                  {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  const bytes = new Uint8Array(sigBuf);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i] .toString(16).padStart(2, '0');
  }
  return `sha256=${hex}`;
}

export async function writeGithubOutputs(
  outputPath        ,
  outputs                        ,
)                {
  await mkdir(path.dirname(outputPath), { recursive: true });
  const lines           = [];
  for (const [key, value] of Object.entries(outputs)) {
    if (value.includes('\n') || value.includes('\r')) {
      const delimiter = `CRA_SWITCH_EOF_${crypto.randomUUID().replace(/-/g, '')}`;
      lines.push(`${key}<<${delimiter}\n${value}\n${delimiter}\n`);
    } else {
      lines.push(`${key}=${value}\n`);
    }
  }
  await appendFile(outputPath, lines.join(''), 'utf8');
}

export function buildStepSummaryMarkdown(params   
                   
                                                   
                          
                                
                         
                   
                               
                                   
                          
                             
                          
                   
                  
 )         {
  const effectiveState = params.triageState ?? params.status;
  const triageReq = params.triageRequiredCount ?? 0;
  const confirmed = params.confirmedExploitedCount ?? 0;

  let badge        ;
  if (effectiveState === 'confirmed_exploited' || effectiveState === 'action_required_24h') {
    badge = '🚨 **CONFIRMED EXPLOITED (24h EU CRA Art. 14 Statutory Clock Active)**';
  } else if (effectiveState === 'triage_required' || effectiveState === 'under_investigation') {
    badge = '⚠️ **TRIAGE REQUIRED (4h Internal SLA — No Statutory 24h Clock Started)**';
  } else if (effectiveState === 'not_affected') {
    badge = '✅ **VERIFIED NOT AFFECTED (OpenVEX Suppressions Applied)**';
  } else {
    badge = '✅ **CLEAN / COMPLIANT (0 Active KEV Matches)**';
  }

  const lines           = [
    `## CRA-Switch — EU CRA Article 14 Compliance Scan`,
    '',
    `- **Repository:** \`${params.repoName}\``,
    `- **Mode:** \`${params.mode ?? 'lockfile_attestation'}\``,
    `- **4-State Triage Status:** ${badge}`,
    `- **Sources Scanned:** ${params.lockfilesScanned.length > 0 ? params.lockfilesScanned.map((f) => `\`${f}\``).join(', ') : '_none_'}`,
    `- **SBOM Components:** ${params.componentCount}`,
    `- **Triage Required (Unconfirmed Matches):** ${triageReq}`,
    `- **Confirmed Exploited (Art. 14 Statutory Clock):** ${confirmed}`,
    `- **Suppressed via \`.cra-vex.json\`:** ${params.suppressedCount}`,
    `- **Artifacts:** \`${params.sbomPath}\`, \`${params.vexPath}\``,
    '',
  ];

  const activeMatches = params.matches.filter((m) => !m.suppressed);
  if (activeMatches.length > 0) {
    lines.push('### Active KEV Matches (EU CRA Article 14 Triage)');
    lines.push('');
    lines.push('| Vulnerability | Sources | Affected PURLs | Summary |');
    lines.push('| --- | --- | --- | --- |');
    for (const m of activeMatches) {
      const id = m.cveId ?? m.vulnId;
      const purls = m.matchedComponents.map((c) => `\`${c.purl}\``).join(', ');
      const safeSummary = m.summary.replace(/\|/g, '\\|');
      lines.push(`| **${id}** | ${m.sources.join(', ')} | ${purls} | ${safeSummary} |`);
    }
    lines.push('');
    if (confirmed > 0) {
      lines.push(
        `> **Statutory Filing Reminder:** Vendor-confirmed active exploitation starts the 24h Early Warning clock. Submit manually via the [ENISA Single Reporting Platform](${ENISA_SRP_PORTAL_URL}).`,
      );
    } else {
      lines.push(
        `> **Triage SLA Notice:** Raw dependency matches enter \`triage_required\` (4h internal triage SLA) and do **NOT** start the statutory 24h ENISA clock until confirmed exploitable in your product. Confirm or record a \`not_affected\` statement in \`.cra-vex.json\`; if confirmed, file manually at [ENISA SRP](${ENISA_SRP_PORTAL_URL}).`,
      );
    }
    lines.push('');
  }

  lines.push(
    `> **Automate 15-min KEV/EUVD watch, signed \`/.well-known/vex.json\` trust portals & 10-year Customer-Owned AWS S3 Object Lock evidence:** [craswitch.dev/#pricing](https://craswitch.dev/#pricing) — Free unlimited public repos · Team $49/mo · Scale $149/mo · Org $399/mo (annual billing saves 2 months).`,
  );
  lines.push('');
  lines.push(`> ${LEGAL_DISCLAIMER}`);
  lines.push('');
  return lines.join('\n');
}

export async function writeGithubStepSummary(summaryPath        , markdown        )                {
  await mkdir(path.dirname(summaryPath), { recursive: true });
  await appendFile(summaryPath, markdown, 'utf8');
}

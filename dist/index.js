import { realpathSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
             
                   
             
                    
                
                  
               
                
                  
                
                  
                 
                                 
import {
  buildOpenVexDocument,
  deriveRepoStatusLevel,
  generateCycloneDxCbom,
  generateCycloneDxSbom,
  matchExploits,
  parseCraVexConfig,
  parseLockfiles,
  parseSbomPayload,
  resolveAlertTriageState,
  validateCycloneDxSbom,
} from './core/index.js';
import {
  buildStepSummaryMarkdown,
  discoverLockfiles,
  readOptionalCraVex,
  readWorkspaceSbomFile,
  signHmacSha256Hex,
  writeGithubOutputs,
  writeGithubStepSummary,
} from './discovery.js';
import { BUNDLED_KEV_FEED } from './kev-baseline.js';

export const DEFAULT_HTTP_TIMEOUT_MS = 15_000;

                                                                   

                                
                      
                    
                      
                                        
                         
                                                                        
                    
                                                   
                        
                        
                         
                                                                                                                                                            
                      
                                                                                                
                            
                  
                                                                                                           
                 
                            
                                 
                                         
                           
                     
 

                                         
                     
              
                    
                      
                                
                                     
                 
 

                                     
                      
                                
                     
                         
                                 
                       
                             
 

                               
                  
                   
                          
                               
                         
                   
                              
                                  
                          
                             
                                   
                   
                  
                    
                          
                      
                       
                          
                                       
                     
                                            
 

function parseBoolEnv(raw                    , defaultValue         )          {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  return defaultValue;
}

function normalizeBaseUrl(rawUrl        )         {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid cra-switch-url protocol "${parsed.protocol}"`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

async function submitOciWebhook(params   
                  
                         
                   
                     
                      
                       
                            
                          
                    
 )                                  {
  const cleanBase = normalizeBaseUrl(params.baseUrl);
  const endpoint = `${cleanBase}/webhooks/oci`;
  const payloadObj                          = {
    event: 'sbom.pushed',
    repository: params.repoName,
    tag: params.releaseTag,
    releaseTag: params.releaseTag,
    sbom: params.sbom,
    vex: params.vex,
  };
  if (params.craVexRaw && params.craVexRaw.trim().length > 0) {
    payloadObj.craVexRaw = params.craVexRaw;
  }
  const payload = JSON.stringify(payloadObj);

  const headers                         = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'User-Agent': 'cra-switch-action/2.0.0',
  };
  if (params.webhookSecret && params.webhookSecret.trim().length > 0) {
    const signature = await signHmacSha256Hex(params.webhookSecret.trim(), payload);
    headers['X-OCI-Signature-256'] = signature;
    headers['X-CRA-Switch-Signature'] = signature;
    headers['X-Hub-Signature-256'] = signature;
  }

  try {
    const res = await params.fetchImpl(endpoint, {
      method: 'POST',
      headers,
      body: payload,
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    return {
      attempted: true,
      ok: res.ok,
      endpoint,
      httpStatus: res.status,
      format: 'cyclonedx',
      ...(res.ok ? {} : { error: `HTTP ${res.status} from ${endpoint}` }),
    };
  } catch (err) {
    return {
      attempted: true,
      ok: false,
      endpoint,
      format: 'cyclonedx',
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function uploadCiSbom(params   
                  
                        
                         
                   
                     
                  
                                   
                            
                          
                    
 )                                  {
  const cleanBase = normalizeBaseUrl(params.baseUrl);
  const endpoint = `${cleanBase}/api/v1/sbom`;

  let sbomParsed         ;
  try {
    sbomParsed = JSON.parse(params.sbomRaw);
  } catch {
    sbomParsed = params.sbomRaw;
  }

  const payloadObj                          = {
    repo: params.repoName,
    releaseTag: params.releaseTag,
    format: params.sbomFormat,
    sbom: sbomParsed,
  };
  if (params.craVexRaw && params.craVexRaw.trim().length > 0) {
    payloadObj.craVexRaw = params.craVexRaw;
  }
  const payload = JSON.stringify(payloadObj);

  const headers                         = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'User-Agent': 'cra-switch-action/2.0.0',
  };
  if (params.sbomApiToken && params.sbomApiToken.trim().length > 0) {
    headers['Authorization'] = `Bearer ${params.sbomApiToken.trim()}`;
  }
  if (params.webhookSecret && params.webhookSecret.trim().length > 0) {
    const signature = await signHmacSha256Hex(params.webhookSecret.trim(), payload);
    headers['X-CRA-Signature-256'] = signature;
    headers['X-Hub-Signature-256'] = signature;
  }

  try {
    const res = await params.fetchImpl(endpoint, {
      method: 'POST',
      headers,
      body: payload,
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    let responseBody                                     ;
    try {
      const parsed = (await res.json())           ;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        responseBody = parsed                           ;
      }
    } catch {
      // Non-JSON response body
    }

    return {
      attempted: true,
      ok: res.ok,
      endpoint,
      httpStatus: res.status,
      format: params.sbomFormat,
      response: responseBody,
      ...(res.ok ? {} : { error: `HTTP ${res.status} from ${endpoint}` }),
    };
  } catch (err) {
    return {
      attempted: true,
      ok: false,
      endpoint,
      format: params.sbomFormat,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function isExploitMatchLike(value         )                        {
  if (!value || typeof value !== 'object') return false;
  const rec = value                           ;
  return (
    typeof rec.vulnId === 'string' &&
    rec.vulnId.length > 0 &&
    Array.isArray(rec.matchedComponents) &&
    typeof rec.suppressed === 'boolean'
  );
}

async function scanLockfilesRemotely(params   
                  
                   
                             
                            
                          
                    
 )                                                           {
  const cleanBase = normalizeBaseUrl(params.baseUrl);
  const endpoint = `${cleanBase}/api/v1/scan`;
  const remoteMatches                 = [];
  const warnings           = [];

  for (const lf of params.lockfiles) {
    try {
      const bodyObj                          = {
        filename: lf.path,
        path: lf.path,
        kind: lf.kind,
        content: lf.content,
        repo: params.repoName,
      };
      if (params.craVexRaw && params.craVexRaw.trim().length > 0) {
        bodyObj.craVexRaw = params.craVexRaw;
      }

      const res = await params.fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': 'cra-switch-action/2.0.0',
        },
        body: JSON.stringify(bodyObj),
        signal: AbortSignal.timeout(params.timeoutMs),
      });

      if (!res.ok) {
        warnings.push(
          `Remote scan ${endpoint} for "${lf.path}" returned HTTP ${res.status}; falling back to bundled KEV baseline.`,
        );
        continue;
      }

      const data = (await res.json())                           ;
      const rawMatches = Array.isArray(data.matches)
        ? data.matches
        : Array.isArray(data.activeMatches)
          ? data.activeMatches
          : [];
      for (const candidate of rawMatches) {
        if (isExploitMatchLike(candidate)) {
          remoteMatches.push(candidate);
        }
      }
    } catch (err) {
      warnings.push(
        `Remote scan ${endpoint} for "${lf.path}" failed (${err instanceof Error ? err.message : String(err)}); falling back to bundled KEV baseline.`,
      );
    }
  }

  return { matches: remoteMatches, warnings };
}

function mergeExploitMatches(
  localMatches                ,
  remoteMatches                ,
)                 {
  if (remoteMatches.length === 0) return localMatches;
  const byKey = new Map                      ();
  const keyOf = (m              )         => (m.cveId ?? m.euvdId ?? m.vulnId).toUpperCase();

  for (const m of localMatches) {
    byKey.set(keyOf(m), m);
  }
  for (const rm of remoteMatches) {
    const key = keyOf(rm);
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, rm);
    } else {
      const mergedSources = Array.from(new Set([...existing.sources, ...rm.sources]));
      const seenPurls = new Set(existing.matchedComponents.map((c) => c.purl));
      const mergedComps = [...existing.matchedComponents];
      for (const comp of rm.matchedComponents) {
        if (!seenPurls.has(comp.purl)) {
          seenPurls.add(comp.purl);
          mergedComps.push(comp);
        }
      }
      byKey.set(key, {
        ...existing,
        cveId: existing.cveId ?? rm.cveId,
        euvdId: existing.euvdId ?? rm.euvdId,
        sources: mergedSources,
        matchedComponents: mergedComps,
        suppressed: existing.suppressed && rm.suppressed,
      });
    }
  }
  return Array.from(byKey.values());
}

export async function runAction(options                = {})                        {
  const workingDir = path.resolve(
    options.workingDir ?? process.env.GITHUB_WORKSPACE ?? process.cwd(),
  );
  const repoName =
    options.repoName ??
    process.env.GITHUB_REPOSITORY ??
    `local/${path.basename(workingDir)}`;
  const releaseTag =
    options.releaseTag ??
    process.env.GITHUB_REF_NAME ??
    'unreleased';
  const lockfilePaths = options.lockfilePaths ?? process.env.INPUT_LOCKFILE_PATHS ?? '';
  const sbomPathInput = (options.sbomPath ?? process.env.INPUT_SBOM_PATH ?? '').trim();
  const sbomApiToken = (options.sbomApiToken ?? process.env.INPUT_SBOM_API_TOKEN ?? '').trim();
  const craSwitchUrl = (options.craSwitchUrl ?? process.env.INPUT_CRA_SWITCH_URL ?? '').trim();
  const webhookSecret = (options.webhookSecret ?? process.env.INPUT_WEBHOOK_SECRET ?? '').trim();

  const failOnConfirmed =
    options.failOnConfirmed !== undefined
      ? options.failOnConfirmed
      : parseBoolEnv(process.env.INPUT_FAIL_ON_CONFIRMED, false);
  const failOnKev =
    options.failOnKev !== undefined
      ? options.failOnKev
      : parseBoolEnv(process.env.INPUT_FAIL_ON_KEV, !failOnConfirmed);

  const outDirInput = options.outDir ?? process.env.INPUT_OUT_DIR ?? '.cra-switch';
  const includeCbom =
    options.cbom !== undefined ? options.cbom : parseBoolEnv(process.env.INPUT_CBOM, false);
  const githubOutputPath = options.githubOutputPath ?? process.env.GITHUB_OUTPUT;
  const githubStepSummaryPath =
    options.githubStepSummaryPath ?? process.env.GITHUB_STEP_SUMMARY;
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const warnings           = [];
  const nowIso = new Date().toISOString();

  // Optional .cra-vex.json (v1 or v2 with triageEvents)
  const rawCraVex = await readOptionalCraVex(workingDir);
  let suppressions                   = [];
  let triageEvents                      = [];
  if (rawCraVex !== null) {
    const parsedConfig = parseCraVexConfig(rawCraVex, '.cra-vex.json');
    suppressions = parsedConfig.suppressions;
    triageEvents = parsedConfig.triageEvents ?? [];
  }

  const mode             = sbomPathInput ? 'ci_sbom_upload' : 'lockfile_attestation';
  let components                  = [];
  let lockfiles                  = [];
  let scannedSources           = [];
  let sbomFormat                       = 'cyclonedx';
  let rawUploadedSbom                = null;
  let existingSbomAbsPath                = null;

  if (mode === 'ci_sbom_upload') {
    // Mode B: Read pre-built CycloneDX 1.6 or SPDX 2.3 SBOM from workspace (symlink-confined)
    const sbomFile = await readWorkspaceSbomFile(workingDir, sbomPathInput);
    const parsedSbom = parseSbomPayload(sbomFile.content, undefined, sbomFile.displayPath);
    sbomFormat = parsedSbom.format;
    components = parsedSbom.components;
    rawUploadedSbom = sbomFile.content;
    existingSbomAbsPath = sbomFile.absPath;
    scannedSources = [sbomFile.displayPath];
  } else {
    // Mode A: Discover and parse repository lockfiles
    lockfiles = await discoverLockfiles(workingDir, lockfilePaths);
    const parsedBatch = parseLockfiles(lockfiles);
    components = parsedBatch.components;
    scannedSources = lockfiles.map((l) => l.path);
  }

  // Generate normalized CycloneDX 1.6 SBOM artifact
  const sbom = generateCycloneDxSbom(repoName, releaseTag, components);
  const sbomCheck = validateCycloneDxSbom(sbom);
  if (!sbomCheck.valid) {
    throw new Error(`Generated CycloneDX SBOM failed validation: ${sbomCheck.errors.join('; ')}`);
  }

  // Evaluate against bundled KEV baseline (+ optional live POST /api/v1/scan in Mode A)
  const feedItems                    = [...(options.feedItems ?? BUNDLED_KEV_FEED)];
  const localMatches = matchExploits(components, feedItems, suppressions);
  let remoteMatches                 = [];

  if (mode === 'lockfile_attestation' && !options.feedItems && craSwitchUrl && lockfiles.length > 0) {
    const remoteScan = await scanLockfilesRemotely({
      baseUrl: craSwitchUrl,
      repoName,
      lockfiles,
      craVexRaw: rawCraVex,
      fetchImpl,
      timeoutMs,
    });
    remoteMatches = remoteScan.matches;
    warnings.push(...remoteScan.warnings);
  }

  let matches = mergeExploitMatches(localMatches, remoteMatches);

  // 4-State Triage Machine: raw matches enter `triage_required` (4h SLA), ONLY explicit
  // `confirmed_exploited` triageEvents start the 24h statutory clock.
  const computeTriage = (currentMatches                ) => {
    const triaged                       = currentMatches.map((match) => {
      const resolved = resolveAlertTriageState(match, suppressions, triageEvents, nowIso);
      return {
        match,
        triageState: resolved.triageState,
        detectedAt: resolved.detectedAt,
        triageSlaDueAt: resolved.triageSlaDueAt,
        statutoryClockStarted: resolved.statutoryClockStarted,
        confirmedAt: resolved.confirmedAt,
        earlyWarningDueAt: resolved.earlyWarningDueAt,
      };
    });
    const open = triaged.filter((t) => t.triageState !== 'not_affected');
    const suppressed = triaged.filter((t) => t.triageState === 'not_affected');
    const triageReq = open.filter((t) => t.triageState === 'triage_required').length;
    const confirmed = open.filter((t) => t.triageState === 'confirmed_exploited').length;
    const state = deriveRepoStatusLevel(
      open.map((t) => ({ triageState: t.triageState, status: 'open' })),
      Math.max(suppressed.length, suppressions.length),
      scannedSources.length > 0 || components.length > 0,
    );
    return {
      triaged,
      suppressedCount: suppressed.length,
      triageRequiredCount: triageReq,
      confirmedExploitedCount: confirmed,
      kevCount: triageReq + confirmed,
      triageState: state,
    };
  };

  let triageSummary = computeTriage(matches);
  let triagedMatches = triageSummary.triaged;
  let triageRequiredCount = triageSummary.triageRequiredCount;
  let confirmedExploitedCount = triageSummary.confirmedExploitedCount;
  let kevCount = triageSummary.kevCount;
  let triageState                  = triageSummary.triageState;
  let suppressedCount = triageSummary.suppressedCount;

  // Build OpenVEX v0.2.0 document
  let vex                  = buildOpenVexDocument({
    repoFullName: repoName,
    releaseTag,
    matches,
    suppressions,
    components,
    ...(triageEvents.length > 0 ? { triageEvents } : {}),
  }                                              );

  // Write CycloneDX SBOM + OpenVEX artifacts into out-dir
  const resolvedOutDir = path.isAbsolute(outDirInput)
    ? outDirInput
    : path.resolve(workingDir, outDirInput);
  await mkdir(resolvedOutDir, { recursive: true });

  const outSbomPath =
    mode === 'ci_sbom_upload' && existingSbomAbsPath
      ? existingSbomAbsPath
      : path.join(resolvedOutDir, 'sbom.cdx.json');
  const vexPath = path.join(resolvedOutDir, 'vex.openvex.json');
  let cbomPath                    ;
  let cbomReport                        ;

  if (mode === 'lockfile_attestation') {
    await writeFile(outSbomPath, `${JSON.stringify(sbom, null, 2)}\n`, 'utf8');
  }
  await writeFile(vexPath, `${JSON.stringify(vex, null, 2)}\n`, 'utf8');
  if (includeCbom) {
    cbomReport = generateCycloneDxCbom(repoName, releaseTag, components);
    cbomPath = path.join(resolvedOutDir, 'cbom.cdx.json');
    await writeFile(cbomPath, `${JSON.stringify(cbomReport.bom, null, 2)}\n`, 'utf8');
  }

  // Remote submission: Mode B -> POST /api/v1/sbom, Mode A -> POST /webhooks/oci
  let remoteSubmission                                    ;
  if (craSwitchUrl) {
    if (mode === 'ci_sbom_upload' && rawUploadedSbom !== null) {
      remoteSubmission = await uploadCiSbom({
        baseUrl: craSwitchUrl,
        sbomApiToken: sbomApiToken || undefined,
        webhookSecret: webhookSecret || undefined,
        repoName,
        releaseTag,
        sbomRaw: rawUploadedSbom,
        sbomFormat,
        craVexRaw: rawCraVex,
        fetchImpl,
        timeoutMs,
      });
      if (!remoteSubmission.ok) {
        warnings.push(
          `Remote CI SBOM upload to ${remoteSubmission.endpoint} failed (${remoteSubmission.error ?? `HTTP ${remoteSubmission.httpStatus ?? 'unknown'}`}).`,
        );
      } else if (remoteSubmission.response) {
        const resp = remoteSubmission.response;
        const rawRemoteMatches = Array.isArray(resp.matches)
          ? resp.matches
          : Array.isArray(resp.activeMatches)
            ? resp.activeMatches
            : [];
        const parsedRemoteMatches = rawRemoteMatches.filter(isExploitMatchLike);
        let vexNeedsRewrite = false;

        if (parsedRemoteMatches.length > 0) {
          matches = mergeExploitMatches(matches, parsedRemoteMatches);
          triageSummary = computeTriage(matches);
          triagedMatches = triageSummary.triaged;
          triageRequiredCount = triageSummary.triageRequiredCount;
          confirmedExploitedCount = triageSummary.confirmedExploitedCount;
          kevCount = triageSummary.kevCount;
          triageState = triageSummary.triageState;
          suppressedCount = triageSummary.suppressedCount;
          vexNeedsRewrite = true;
        }

        if (typeof resp.triageRequiredCount === 'number') {
          triageRequiredCount = Math.max(triageRequiredCount, resp.triageRequiredCount);
        }
        if (typeof resp.confirmedExploitedCount === 'number') {
          confirmedExploitedCount = Math.max(
            confirmedExploitedCount,
            resp.confirmedExploitedCount,
          );
        }
        kevCount = triageRequiredCount + confirmedExploitedCount;
        if (confirmedExploitedCount > 0) {
          triageState = 'confirmed_exploited';
        } else if (triageRequiredCount > 0) {
          triageState = 'triage_required';
        }

        const remoteOpenVex =
          resp.openVex &&
          typeof resp.openVex === 'object' &&
          Array.isArray((resp.openVex                           ).statements)
            ? (resp.openVex                   )
            : resp.vex &&
                typeof resp.vex === 'object' &&
                Array.isArray((resp.vex                           ).statements)
              ? (resp.vex                   )
              : null;

        if (remoteOpenVex) {
          vex = remoteOpenVex;
          vexNeedsRewrite = true;
        } else if (vexNeedsRewrite) {
          vex = buildOpenVexDocument({
            repoFullName: repoName,
            releaseTag,
            matches,
            suppressions,
            components,
            ...(triageEvents.length > 0 ? { triageEvents } : {}),
          }                                              );
        } else if (kevCount > matches.filter((m) => !m.suppressed).length) {
          // Server detected additional KEV hits beyond local baseline without returning full matches/openVex
          const remoteVulnIds           = Array.isArray(resp.matchedVulnIds)
            ? resp.matchedVulnIds.filter((v)              => typeof v === 'string' && v.trim().length > 0)
            : [];
          const syntheticVulns =
            remoteVulnIds.length > 0 ? remoteVulnIds : ['CRA-SWITCH-REMOTE-KEV'];
          const existingIds = new Set(
            matches.map((m) => (m.cveId ?? m.euvdId ?? m.vulnId).toUpperCase()),
          );
          const addedMatches                 = [];
          for (const vid of syntheticVulns) {
            if (existingIds.has(vid.toUpperCase())) continue;
            addedMatches.push({
              vulnId: vid,
              ...(vid.toUpperCase().startsWith('CVE-') ? { cveId: vid.toUpperCase() } : {}),
              sources: ['cisa_kev'],
              matchedComponents: components.slice(0, 1),
              summary:
                'Remote CRA-Switch KEV/EUVD match detected during Mode B CI SBOM upload; triage required.',
              references: [],
              suppressed: false,
            });
          }
          if (addedMatches.length > 0) {
            matches = mergeExploitMatches(matches, addedMatches);
            vex = buildOpenVexDocument({
              repoFullName: repoName,
              releaseTag,
              matches,
              suppressions,
              components,
              ...(triageEvents.length > 0 ? { triageEvents } : {}),
            }                                              );
            vexNeedsRewrite = true;
          }
        }

        if (vexNeedsRewrite) {
          await writeFile(vexPath, `${JSON.stringify(vex, null, 2)}\n`, 'utf8');
        }
      }
    } else {
      remoteSubmission = await submitOciWebhook({
        baseUrl: craSwitchUrl,
        webhookSecret: webhookSecret || undefined,
        repoName,
        releaseTag,
        sbom,
        vex,
        craVexRaw: rawCraVex,
        fetchImpl,
        timeoutMs,
      });
      if (!remoteSubmission.ok) {
        warnings.push(
          `Remote OCI webhook submission failed (${remoteSubmission.error ?? `HTTP ${remoteSubmission.httpStatus ?? 'unknown'}`}).`,
        );
      }
    }
  }

  const componentCount = sbom.components.length;
  const status                  = triageState;

  // Write GITHUB_OUTPUT & GITHUB_STEP_SUMMARY if configured
  if (githubOutputPath && githubOutputPath.trim().length > 0) {
    await writeGithubOutputs(githubOutputPath, {
      'component-count': String(componentCount),
      'kev-count': String(kevCount),
      'triage-required-count': String(triageRequiredCount),
      'confirmed-exploited-count': String(confirmedExploitedCount),
      status,
      'triage-state': triageState,
      mode,
      'sbom-path': outSbomPath,
      'vex-path': vexPath,
      ...(cbomPath ? { 'cbom-path': cbomPath } : {}),
      ...(cbomReport
        ? { 'cbom-quantum-vulnerable-count': String(cbomReport.summary.quantumVulnerableAsymmetric) }
        : {}),
    });
  }

  if (githubStepSummaryPath && githubStepSummaryPath.trim().length > 0) {
    let markdown = buildStepSummaryMarkdown({
      repoName,
      mode,
      status,
      triageState,
      componentCount,
      kevCount,
      triageRequiredCount,
      confirmedExploitedCount,
      suppressedCount,
      lockfilesScanned: scannedSources,
      matches,
      sbomPath: outSbomPath,
      vexPath,
    });
    if (cbomReport) {
      const s = cbomReport.summary;
      markdown += [
        '',
        '### Dependency-Level CycloneDX 1.6 CBOM (Lockfile Heuristic — Not AST Inspection)',
        `Detected **${s.cryptoDependenciesFound}** crypto dependencies (**${s.quantumVulnerableAsymmetric}** quantum-vulnerable asymmetric, **${s.quantumWeakenedSymmetric}** quantum-weakened symmetric, **${s.legacyBrokenPrimitives}** legacy broken, **${s.pqcCapableDependencies}** PQC-capable).`,
        ...(cbomReport.findings.length > 0
          ? [
              '',
              '| Package | Classical Family | Quantum Risk | NIST PQC Target |',
              '| --- | --- | --- | --- |',
              ...cbomReport.findings.map(
                (f) =>
                  `| \`${f.packageName}@${f.packageVersion}\` | ${f.algorithmFamily} | \`${f.quantumRisk}\` | ${f.recommendedPqcTarget} |`,
              ),
            ]
          : []),
        '',
        `> ${cbomReport.scopeDisclaimer}`,
        '',
      ].join('\n');
    }
    await writeGithubStepSummary(githubStepSummaryPath, markdown);
  }

  const modeBAuthOrUploadFailed =
    mode === 'ci_sbom_upload' &&
    Boolean(remoteSubmission?.attempted && !remoteSubmission.ok) &&
    (remoteSubmission?.httpStatus === 401 ||
      remoteSubmission?.httpStatus === 403 ||
      (remoteSubmission?.httpStatus !== undefined && remoteSubmission.httpStatus >= 400));

  const shouldFail =
    modeBAuthOrUploadFailed ||
    (failOnConfirmed && confirmedExploitedCount > 0) ||
    (failOnKev && kevCount > 0);
  const exitCode        = shouldFail ? 1 : 0;

  return {
    exitCode,
    mode,
    status,
    triageState,
    componentCount,
    kevCount,
    triageRequiredCount,
    confirmedExploitedCount,
    suppressedCount,
    lockfilesScanned: scannedSources,
    sbomFormat,
    sbomPath: outSbomPath,
    vexPath,
    ...(cbomPath ? { cbomPath } : {}),
    ...(cbomReport ? { cbomReport } : {}),
    sbom,
    vex,
    matches,
    triagedMatches,
    warnings,
    remoteSubmission,
  };
}

function isExecutedDirectly()          {
  if (!process.argv[1]) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const argvPath = realpathSync(path.resolve(process.argv[1]));
    return selfPath === argvPath;
  } catch {
    try {
      return path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]);
    } catch {
      return false;
    }
  }
}

if (isExecutedDirectly()) {
  runAction()
    .then((result) => {
      for (const w of result.warnings) {
        console.warn(`[cra-switch-action] warning: ${w}`);
      }
      if (result.remoteSubmission && !result.remoteSubmission.ok) {
        console.error(
          `[cra-switch-action] remote submission failed: ${result.remoteSubmission.error ?? `HTTP ${result.remoteSubmission.httpStatus ?? 'unknown'}`}`,
        );
      }
      const msg = `[cra-switch-action] mode=${result.mode} triage_state=${result.triageState} components=${result.componentCount} triage_required=${result.triageRequiredCount} confirmed_exploited=${result.confirmedExploitedCount} suppressed=${result.suppressedCount} sbom=${result.sbomPath} vex=${result.vexPath}`;
      if (result.exitCode !== 0) {
        console.error(msg);
      } else {
        console.log(msg);
      }
      process.exitCode = result.exitCode;
    })
    .catch((err) => {
      console.error(
        `[cra-switch-action] fatal error: ${err instanceof Error ? err.message : String(err)}`,
      );
      process.exitCode = 1;
    });
}

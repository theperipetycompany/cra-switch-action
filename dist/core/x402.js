/**
 * HTTP 402 (x402) M2M Base USDC attestation challenge & payment verifier.
 * Supports:
 * 1. Live Coinbase CDP / x402 facilitator HTTP verification (`POST /verify`)
 * 2. Deterministic WebCrypto HMAC-SHA256 test/demo mode for offline/local validation
 */

import { SCHEMA_VERSIONS } from './types.js';
                                                                                        
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  canonicalJson,
  constantTimeEqual,
  sha256Hex,
  utf8ToBytes,
} from './crypto-utils.js';

export const BASE_MAINNET_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'         ;
export const BASE_SEPOLIA_USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e'         ;
export const DEFAULT_X402_PRICE_ATOMIC = '30000'         ; // $0.03 USDC (6 decimals)
export const DEFAULT_X402_FACILITATOR_URL = 'https://x402.org/facilitator'         ;

const EVM_ADDRESS_REGEX = /^0x[0-9a-fA-F]{40}$/;

/**
 * Validates a 20-byte hex EVM address (`0x` followed by 40 hexadecimal characters).
 */
export function isValidEvmAddress(addr        )          {
  return typeof addr === 'string' && EVM_ADDRESS_REGEX.test(addr.trim());
}

export const DEFAULT_X402_BAZAAR_METADATA                     = {
  discoverable: true,
  category: 'security-compliance',
  tags: ['eu-cra', 'article-14', 'openvex', 'sbom', 'enisa'],
  inputSchema: {
    type: 'object',
    properties: {
      org: { type: 'string', description: 'Repository organization or owner slug' },
      repo: { type: 'string', description: 'Repository name slug' },
    },
    required: ['org', 'repo'],
  },
  outputSchema: {
    type: 'object',
    properties: {
      status: {
        type: 'string',
        description: 'EU CRA Article 14 4-state triage posture (clean, not_affected, triage_required, confirmed_exploited)',
      },
      repo: { type: 'string', description: 'Repository identifier (org/repo)' },
      vex: { type: 'object', description: 'Ed25519-signed OpenVEX v0.2.0 JSON document' },
      receipt: { type: 'object', description: 'Verified Base USDC x402 payment receipt' },
    },
    required: ['status', 'repo', 'vex', 'receipt'],
  },
};

                                          
                   
                
                       
                             
                   
                 
                             
                                       
 

                                        
              
                           
                                  
         
                   
                  
                             
                               
    
 

                                             
                 
                  
                     
                  
 

                                           
                                                                                      
                      
                                                                           
                          
                                                                               
                           
                                                                           
                  
                                                                                
                     
 

                                          
                 
                               
                 
 

                                
                 
                  
                  
                   
                
                
                 
                
                 
                    
                    
 

                                 
                                
               
 

async function computeHmacSha256Base64Url(message        , secret        )                  {
  const key = await crypto.subtle.importKey(
    'raw',
    utf8ToBytes(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, utf8ToBytes(message));
  return bytesToBase64Url(new Uint8Array(sig));
}

/**
 * Builds an HTTP 402 Payment Required x402 challenge payload and standard response headers
 * for Base USDC micropayments.
 */
export function buildX402Challenge(input                         )                        {
  const payTo = input.payTo.trim();
  if (!isValidEvmAddress(payTo)) {
    throw new Error(
      `Invalid x402 payTo EVM address: "${input.payTo}" (expected 0x followed by 40 hex chars)`,
    );
  }
  const network = input.network ?? 'base';
  const asset = (
    input.asset ?? (network === 'base-sepolia' ? BASE_SEPOLIA_USDC : BASE_MAINNET_USDC)
  ).trim();
  if (!isValidEvmAddress(asset)) {
    throw new Error(
      `Invalid x402 asset EVM address: "${asset}" (expected 0x followed by 40 hex chars)`,
    );
  }
  const maxAmountRequired = input.maxAmountRequired ?? DEFAULT_X402_PRICE_ATOMIC;
  const maxTimeoutSeconds = input.maxTimeoutSeconds ?? 300;

  const bazaar                     = {
    discoverable: input.bazaar?.discoverable ?? DEFAULT_X402_BAZAAR_METADATA.discoverable,
    category: input.bazaar?.category ?? DEFAULT_X402_BAZAAR_METADATA.category,
    tags: input.bazaar?.tags ?? [...DEFAULT_X402_BAZAAR_METADATA.tags],
    inputSchema: input.bazaar?.inputSchema ?? DEFAULT_X402_BAZAAR_METADATA.inputSchema,
    outputSchema: input.bazaar?.outputSchema ?? DEFAULT_X402_BAZAAR_METADATA.outputSchema,
  };

  const challenge                = {
    x402Version: SCHEMA_VERSIONS.x402,
    scheme: 'exact',
    network,
    maxAmountRequired,
    resource: input.resource,
    description:
      input.description ?? 'CRA-Switch signed EU CRA Article 14 posture & OpenVEX attestation',
    mimeType: 'application/json',
    payTo,
    maxTimeoutSeconds,
    asset,
    extra: {
      name: 'USD Coin',
      version: '2',
    },
    bazaar,
  };

  const headers                         = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Payment-Required': 'x402',
    'X-Payment-Version': String(challenge.x402Version),
    'X-Payment-Scheme': challenge.scheme,
    'X-Payment-Network': challenge.network,
    'X-Payment-Asset': challenge.asset,
    'X-Payment-Amount': challenge.maxAmountRequired,
    'X-Payment-PayTo': challenge.payTo,
    'WWW-Authenticate': `x402 scheme="${challenge.scheme}", network="${challenge.network}", asset="${challenge.asset}", amount="${challenge.maxAmountRequired}", payTo="${challenge.payTo}"`,
  };

  return {
    status: 402,
    challenge,
    headers,
    body: {
      x402Version: SCHEMA_VERSIONS.x402,
      error: 'Payment Required',
      accepts: [challenge],
      bazaar,
    },
  };
}

/**
 * Creates a deterministic HMAC-SHA256 signed x402 payment proof for local dev, demos,
 * and offline automated test suites.
 */
export async function createTestX402Proof(
  challenge               ,
  secret        ,
  opts                             ,
)                  {
  if (!secret || secret.trim().length === 0) {
    throw new Error('createTestX402Proof requires a non-empty secret');
  }
  const timestamp = opts?.timestamp ?? Math.floor(Date.now() / 1000);
  const payer = opts?.payer ?? '0x000000000000000000000000000000000000dEaD';
  const amount = opts?.amount ?? challenge.maxAmountRequired;
  const txHash =
    opts?.txHash ??
    `0x${sha256Hex(`${challenge.network}:${challenge.resource}:${challenge.payTo}:${amount}:${payer}:${timestamp}`)}`;

  const payload                       = {
    x402Version: 1,
    scheme: 'exact',
    network: challenge.network,
    resource: challenge.resource,
    payTo: challenge.payTo,
    asset: challenge.asset,
    amount,
    payer,
    txHash,
    timestamp,
    mode: 'hmac-test',
  };

  const hmac = await computeHmacSha256Base64Url(canonicalJson(payload), secret);
  const envelope                        = { payload, hmac };
  return bytesToBase64Url(utf8ToBytes(JSON.stringify(envelope)));
}

function tryDecodeProofJson(proofHeader        )                                 {
  const trimmed = proofHeader.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      return parsed && typeof parsed === 'object' ? (parsed                           ) : null;
    } catch {
      return null;
    }
  }
  try {
    const decoded = bytesToUtf8(base64UrlToBytes(trimmed));
    const parsed = JSON.parse(decoded);
    return parsed && typeof parsed === 'object' ? (parsed                           ) : null;
  } catch {
    return null;
  }
}

/**
 * Verifies an x402 payment proof header against a challenge.
 * Supports deterministic HMAC test/demo proofs (when `opts.testSecret` is provided)
 * as well as live Coinbase CDP / x402 facilitator HTTP verification.
 */
export async function verifyX402Payment(
  proofHeader                           ,
  challenge               ,
  opts                           ,
)                                   {
  if (!proofHeader || proofHeader.trim().length === 0) {
    return { valid: false, error: 'Missing X-Payment-Proof header' };
  }

  const trimmedProof = proofHeader.trim();
  const decoded = tryDecodeProofJson(trimmedProof);

  // Path 1: Deterministic HMAC test/demo mode
  if (
    decoded &&
    decoded.payload &&
    typeof decoded.payload === 'object' &&
    (decoded.payload                           ).mode === 'hmac-test'
  ) {
    if (!opts?.testSecret) {
      return { valid: false, error: 'Test HMAC payment proof rejected when testSecret is not configured' };
    }
    const envelope = decoded                                    ;
    const p = envelope.payload;
    if (typeof envelope.hmac !== 'string' || !envelope.hmac) {
      return { valid: false, error: 'Malformed HMAC test proof: missing hmac' };
    }

    const expectedHmac = await computeHmacSha256Base64Url(canonicalJson(p), opts.testSecret);
    if (!constantTimeEqual(expectedHmac, envelope.hmac)) {
      return { valid: false, error: 'Invalid HMAC test proof signature' };
    }

    if (p.network !== challenge.network) {
      return { valid: false, error: `Network mismatch: expected ${challenge.network}, got ${p.network}` };
    }
    if (p.resource !== challenge.resource) {
      return { valid: false, error: 'Resource mismatch in payment proof' };
    }
    if (p.payTo.toLowerCase() !== challenge.payTo.toLowerCase()) {
      return { valid: false, error: 'payTo address mismatch in payment proof' };
    }
    if (p.asset.toLowerCase() !== challenge.asset.toLowerCase()) {
      return { valid: false, error: 'Asset contract mismatch in payment proof' };
    }

    try {
      if (BigInt(p.amount) < BigInt(challenge.maxAmountRequired)) {
        return { valid: false, error: 'Insufficient USDC atomic amount in payment proof' };
      }
    } catch {
      return { valid: false, error: 'Invalid numeric amount in payment proof' };
    }

    const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
    if (
      typeof p.timestamp !== 'number' ||
      Math.abs(nowSec - p.timestamp) > challenge.maxTimeoutSeconds
    ) {
      return { valid: false, error: 'Payment proof timestamp expired or out of window' };
    }

    return {
      valid: true,
      receipt: {
        txHash: p.txHash,
        payer: p.payer,
        amountUsdcAtomic: p.amount,
        network: p.network,
        verifiedAt: new Date(nowSec * 1000).toISOString(),
        facilitator: 'hmac-test-mode',
      },
    };
  }

  // Path 2: Live Coinbase CDP / x402 facilitator HTTP verification + on-chain settlement
  const facilitatorBase = (opts?.facilitatorUrl ?? DEFAULT_X402_FACILITATOR_URL).replace(/\/+$/, '');
  const fetchFn = opts?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    return { valid: false, error: 'Fetch API unavailable for facilitator verification' };
  }

  const timeoutMs =
    typeof opts?.timeoutMs === 'number' && opts.timeoutMs > 0 ? opts.timeoutMs : 8_000;

  const postFacilitator = async (endpoint                       )                    => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetchFn(`${facilitatorBase}${endpoint}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          x402Version: challenge.x402Version,
          paymentHeader: trimmedProof,
          paymentRequirements: challenge,
        }),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  };

  try {
    const verifyRes = await postFacilitator('/verify');
    if (!verifyRes.ok) {
      return {
        valid: false,
        error: `Facilitator rejected payment verification (HTTP ${verifyRes.status})`,
      };
    }

    const verifyData = (await verifyRes.json())                           ;
    if (verifyData.isValid !== true) {
      const reason =
        typeof verifyData.invalidReason === 'string' && verifyData.invalidReason.length > 0
          ? verifyData.invalidReason
          : 'Facilitator marked payment proof invalid';
      return { valid: false, error: reason };
    }

    // x402 `/verify` is off-chain only; execute `/settle` to confirm on-chain settlement
    const settleRes = await postFacilitator('/settle');
    if (!settleRes.ok) {
      return {
        valid: false,
        error: `Facilitator failed payment settlement (HTTP ${settleRes.status})`,
      };
    }

    const settleData = (await settleRes.json())                           ;
    if (settleData.success === false) {
      const reason =
        typeof settleData.errorReason === 'string' && settleData.errorReason.length > 0
          ? settleData.errorReason
          : typeof settleData.error === 'string' && settleData.error.length > 0
            ? settleData.error
            : 'Facilitator settlement rejected payment';
      return { valid: false, error: reason };
    }

    const rawTxHash =
      typeof settleData.txHash === 'string' && settleData.txHash.trim().length > 0
        ? settleData.txHash.trim()
        : typeof settleData.transaction === 'string' && settleData.transaction.trim().length > 0
          ? settleData.transaction.trim()
          : '';
    if (!rawTxHash) {
      return {
        valid: false,
        error: 'Facilitator settlement did not return an on-chain transaction hash',
      };
    }

    const payer =
      typeof settleData.payer === 'string' && settleData.payer.trim().length > 0
        ? settleData.payer.trim()
        : typeof verifyData.payer === 'string' && verifyData.payer.trim().length > 0
          ? verifyData.payer.trim()
          : 'verified-payer';
    const nowSec = opts?.nowSec ?? Math.floor(Date.now() / 1000);

    return {
      valid: true,
      receipt: {
        txHash: rawTxHash,
        payer,
        amountUsdcAtomic: challenge.maxAmountRequired,
        network: challenge.network,
        verifiedAt: new Date(nowSec * 1000).toISOString(),
        facilitator: facilitatorBase,
      },
    };
  } catch (err) {
    const isAbort =
      err instanceof Error && (err.name === 'AbortError' || err.message.includes('aborted'));
    return {
      valid: false,
      error: isAbort
        ? `Facilitator request timed out after ${timeoutMs}ms`
        : `Facilitator verification failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

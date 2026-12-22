import type { BytecodeAnalysisResult, BytecodeOpcodeHit, BytecodeSelectorHit } from './types';

interface OpcodeMeta {
  opcode: string;
  risk: 'high' | 'medium' | 'info';
  note: string;
}

const WATCHED_OPCODES: Record<number, OpcodeMeta> = {
  0xff: {
    opcode: 'SELFDESTRUCT',
    risk: 'high',
    note: 'Contract can self-destruct or send remaining ETH (deprecated post-Cancun EIP-6780 behavior still warrants review).',
  },
  0xf4: {
    opcode: 'DELEGATECALL',
    risk: 'high',
    note: 'Executes external code inside caller storage context — verify target immutability and storage layout compatibility.',
  },
  0xf2: {
    opcode: 'CALLCODE',
    risk: 'high',
    note: 'Legacy opcode similar to DELEGATECALL; verify why it is present in modern bytecode.',
  },
  0xf5: {
    opcode: 'CREATE2',
    risk: 'medium',
    note: 'Deterministic contract deployment present — review initialization and redeploy assumptions.',
  },
  0x32: {
    opcode: 'ORIGIN',
    risk: 'high',
    note: 'Reads tx.origin. Using tx.origin for authorization enables phishing relay attacks (SWC-115).',
  },
  0x3c: {
    opcode: 'EXTCODECOPY',
    risk: 'info',
    note: 'Copies external contract bytecode (common in clones/proxies).',
  },
  0x42: {
    opcode: 'TIMESTAMP',
    risk: 'info',
    note: 'Reads block.timestamp — ensure short windows are not used as strong randomness.',
  },
  0x41: {
    opcode: 'COINBASE',
    risk: 'info',
    note: 'Reads block proposer address.',
  },
};

const KNOWN_SELECTORS: Record<string, { signature: string; category: string; note: string }> = {
  '095ea7b3': { signature: 'approve(address,uint256)', category: 'ERC-20', note: 'Token allowance grant.' },
  a9059cbb: { signature: 'transfer(address,uint256)', category: 'ERC-20', note: 'Direct token transfer.' },
  '23b872dd': { signature: 'transferFrom(address,address,uint256)', category: 'ERC-20', note: 'Delegated token pull.' },
  d505accf: { signature: 'permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', category: 'EIP-2612', note: 'Gasless signature approval — verify domain separator & nonce.' },
  '30f116dd': { signature: 'permitTransferFrom(...)', category: 'Permit2', note: 'Permit2 transfer signature vector.' },
  a22cb465: { signature: 'setApprovalForAll(address,bool)', category: 'ERC-721/1155', note: 'Operator-wide NFT approval.' },
  '8da5cb5b': { signature: 'owner()', category: 'Access Control', note: 'Ownable owner getter.' },
  '715018a6': { signature: 'renounceOwnership()', category: 'Access Control', note: 'Ownership renunciation.' },
  f2fde38b: { signature: 'transferOwnership(address)', category: 'Access Control', note: 'Privileged ownership transfer — verify 2-step pattern.' },
  '3659cfe6': { signature: 'upgradeTo(address)', category: 'Proxy', note: 'UUPS/Proxy implementation upgrade — verify strict access control.' },
  '4f1ef286': { signature: 'upgradeToAndCall(address,bytes)', category: 'Proxy', note: 'Upgrade + delegatecall initializer.' },
  '3ccfd60b': { signature: 'withdraw()', category: 'Treasury', note: 'Withdrawal entrypoint — verify reentrancy & balance updates.' },
  '2e1a7d4d': { signature: 'withdraw(uint256)', category: 'Treasury', note: 'Parameterized withdrawal entrypoint.' },
  '40c10f19': { signature: 'mint(address,uint256)', category: 'Supply', note: 'Token minting function — verify minter role controls.' },
  '8456cb59': { signature: 'pause()', category: 'Emergency', note: 'Circuit-breaker pause control.' },
  '3f4ba83a': { signature: 'unpause()', category: 'Emergency', note: 'Resume control.' },
  '44337ea1': { signature: 'blacklist(address)', category: 'Compliance', note: 'Address restriction control.' },
  '0x00': { signature: 'fallback', category: 'Internal', note: 'Fallback marker.' },
};

// EIP-1967 implementation storage slot (keccak256('eip1967.proxy.implementation') - 1)
const EIP1967_IMPL_SLOT = '360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
// EIP-1167 minimal proxy runtime prefix
const EIP1167_PREFIX = '363d3d373d3d3d363d73';

export function extractBytecodeHex(input: string): string | null {
  const trimmed = input.trim();
  const direct = trimmed.replace(/^0x/i, '');
  if (direct.length >= 20 && direct.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(direct)) {
    return direct.toLowerCase();
  }
  const match = /\b0x([0-9a-fA-F]{80,})\b/.exec(trimmed);
  if (match && match[1].length % 2 === 0) {
    return match[1].toLowerCase();
  }
  return null;
}

export function analyzeEvmBytecode(rawInput: string, sourceFile: string): BytecodeAnalysisResult {
  const cleanHex = extractBytecodeHex(rawInput);
  if (!cleanHex) {
    return {
      id: `bc-${sourceFile}`,
      sourceFile,
      byteLength: 0,
      isValidHex: false,
      hasSolidityMetadata: false,
      proxyPattern: 'none',
      opcodes: [],
      selectors: [],
      summaryNotes: ['Input did not contain valid even-length EVM bytecode hex.'],
    };
  }

  const byteLength = cleanHex.length / 2;
  const opcodeCounts = new Map<number, number>();
  const selectorSet = new Set<string>();

  // Detect Solidity CBOR metadata trailer heuristic (a264697066735822 = {"ipfs":...} or a264736f6c63 = {"solc":...})
  const hasSolidityMetadata =
    cleanHex.includes('a264697066735822') ||
    cleanHex.includes('a264736f6c63') ||
    cleanHex.includes('a165627a7a72');

  let proxyPattern: BytecodeAnalysisResult['proxyPattern'] = 'none';
  if (cleanHex.includes(EIP1167_PREFIX)) {
    proxyPattern = 'eip-1167-minimal';
  } else if (cleanHex.includes(EIP1967_IMPL_SLOT)) {
    proxyPattern = 'eip-1967-slot';
  }

  // Strip trailing CBOR metadata bytes when scanning opcodes so metadata isn't misparsed
  let codeEnd = byteLength;
  if (hasSolidityMetadata && byteLength >= 2) {
    const metaLen = parseInt(cleanHex.slice(cleanHex.length - 4), 16);
    if (metaLen > 0 && metaLen + 2 < byteLength) {
      codeEnd = byteLength - metaLen - 2;
    }
  }

  // Disassemble sequentially, properly skipping PUSH1..PUSH32 immediate operands!
  let i = 0;
  while (i < codeEnd) {
    const byte = parseInt(cleanHex.slice(i * 2, i * 2 + 2), 16);

    if (byte >= 0x60 && byte <= 0x7f) {
      const pushBytes = byte - 0x5f;
      if (byte === 0x63 && i + 1 + 4 <= codeEnd) {
        // PUSH4 — common ABI function selector in dispatch table
        const sel = cleanHex.slice((i + 1) * 2, (i + 5) * 2);
        if (KNOWN_SELECTORS[sel]) {
          selectorSet.add(sel);
        }
      }
      i += 1 + pushBytes;
      continue;
    }

    if (WATCHED_OPCODES[byte]) {
      opcodeCounts.set(byte, (opcodeCounts.get(byte) ?? 0) + 1);
    }
    i++;
  }

  const opcodes: BytecodeOpcodeHit[] = [];
  for (const [byte, count] of opcodeCounts.entries()) {
    const meta = WATCHED_OPCODES[byte];
    opcodes.push({
      opcode: meta.opcode,
      hex: `0x${byte.toString(16).padStart(2, '0')}`,
      count,
      risk: meta.risk,
      note: meta.note,
    });
  }
  const riskRank = { high: 0, medium: 1, info: 2 };
  opcodes.sort((a, b) => riskRank[a.risk] - riskRank[b.risk]);

  const selectors: BytecodeSelectorHit[] = Array.from(selectorSet).map((sel) => ({
    selector: `0x${sel}`,
    signature: KNOWN_SELECTORS[sel].signature,
    category: KNOWN_SELECTORS[sel].category,
    note: KNOWN_SELECTORS[sel].note,
  }));

  const summaryNotes: string[] = [];
  if (proxyPattern === 'eip-1167-minimal') {
    summaryNotes.push('Matches EIP-1167 minimal clone proxy pattern delegating all calls to an implementation address.');
  } else if (proxyPattern === 'eip-1967-slot') {
    summaryNotes.push('References EIP-1967 upgradeable proxy implementation storage slot.');
  }
  if (hasSolidityMetadata) {
    summaryNotes.push('Solidity CBOR metadata trailer detected (excluded from opcode disassembly).');
  }
  if (opcodeCounts.has(0x32)) {
    summaryNotes.push('Contains ORIGIN (0x32) opcode — confirm tx.origin is not used for authorization.');
  }
  if (opcodeCounts.has(0xff)) {
    summaryNotes.push('Contains SELFDESTRUCT (0xff) opcode — verify emergency/lifecycle access controls.');
  }
  if (opcodeCounts.has(0xf4)) {
    summaryNotes.push('Contains DELEGATECALL (0xf4) opcode — confirm target address is strictly controlled.');
  }
  if (summaryNotes.length === 0) {
    summaryNotes.push('No high-risk privileged opcodes flagged in static disassembly. Continue with full Solidity source/audit review.');
  }

  return {
    id: `bc-${sourceFile}-${byteLength}`,
    sourceFile,
    byteLength,
    isValidHex: true,
    hasSolidityMetadata,
    proxyPattern,
    opcodes,
    selectors,
    summaryNotes,
  };
}

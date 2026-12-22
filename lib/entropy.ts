// Pure Shannon entropy scoring & false-positive reduction utilities

export function calculateShannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  const len = input.length;
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export interface FalsePositiveEvaluation {
  suppressed: boolean;
  reason?: string;
  confidenceScore: number; // 0..100
  entropy: number;
}

const PLACEHOLDER_TERMS =
  /(?:example|sample|dummy|fake|placeholder|changeme|your[_\s-]?key|insert[_\s-]?here|replace[_\s-]?me|redacted|todo|xxxx|test[_\s-]?token|mock[_\s-]?secret|demo[_\s-]?secret)/i;

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REPEATING_CHAR_REGEX = /^(.)\1{6,}$/;
const PURE_NUMERIC_REGEX = /^\d+$/;
const CSS_OR_SLUG_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+){2,}$/;

export function isLikelyTestOrFixtureFile(fileName: string): boolean {
  return /(?:^|\/)(?:__tests__|__mocks__|fixtures?|mocks?|stories|spec)(?:\/|$)|\.(?:test|spec|stories|mock)\.[jt]sx?$/i.test(
    fileName
  );
}

export function isCommentOnlyLine(lineText: string): boolean {
  const t = lineText.trim();
  return (
    t.startsWith('//') ||
    t.startsWith('/*') ||
    t.startsWith('* ') ||
    t.startsWith('<!--') ||
    (t.startsWith('#') && !t.startsWith('#!'))
  );
}

export function evaluateSecretCandidate(
  value: string,
  fileName: string,
  lineText: string,
  isStrongFormat = false
): FalsePositiveEvaluation {
  const trimmed = value.trim();
  const entropy = calculateShannonEntropy(trimmed);

  // Known strong structured formats (AWS ID, PEM header, JWT alg:none) are never suppressed solely for low entropy
  if (!isStrongFormat) {
    if (PLACEHOLDER_TERMS.test(trimmed)) {
      return {
        suppressed: true,
        reason: 'Value matches common placeholder/demo token wording.',
        confidenceScore: 18,
        entropy,
      };
    }
    if (UUID_REGEX.test(trimmed)) {
      return {
        suppressed: true,
        reason: 'Value matches a standard UUID identifier format rather than a secret.',
        confidenceScore: 15,
        entropy,
      };
    }
    if (REPEATING_CHAR_REGEX.test(trimmed) || PURE_NUMERIC_REGEX.test(trimmed)) {
      return {
        suppressed: true,
        reason: 'Low character diversity (repeating or digits only).',
        confidenceScore: 12,
        entropy,
      };
    }
    if (CSS_OR_SLUG_REGEX.test(trimmed) && entropy < 3.4) {
      return {
        suppressed: true,
        reason: 'Matches lowercase hyphenated slug or CSS identifier pattern.',
        confidenceScore: 22,
        entropy,
      };
    }
    if (trimmed.length >= 16 && entropy < 2.8) {
      return {
        suppressed: true,
        reason: `Low Shannon entropy (${entropy} bits/char) for a credential candidate.`,
        confidenceScore: 28,
        entropy,
      };
    }
    if (/^[a-f0-9]{32}$/i.test(trimmed) && /md5|hash|checksum|etag|digest/i.test(lineText)) {
      return {
        suppressed: true,
        reason: 'Context indicates checksum/hash digest rather than credential.',
        confidenceScore: 25,
        entropy,
      };
    }
  }

  let confidenceScore = isStrongFormat ? 88 : 55;
  if (entropy >= 4.2) confidenceScore += 18;
  else if (entropy >= 3.5) confidenceScore += 10;
  else if (entropy < 2.9 && !isStrongFormat) confidenceScore -= 15;

  if (isLikelyTestOrFixtureFile(fileName)) {
    confidenceScore -= 25;
  }
  if (isCommentOnlyLine(lineText) && !isStrongFormat) {
    return {
      suppressed: true,
      reason: 'Appears inside a commented-out line.',
      confidenceScore: Math.max(15, confidenceScore - 30),
      entropy,
    };
  }

  return {
    suppressed: false,
    confidenceScore: Math.min(99, Math.max(10, confidenceScore)),
    entropy,
  };
}

export function evaluateFindingFalsePositive(
  ruleId: string,
  fileName: string,
  lineText: string,
  baseConfidence: 'high' | 'medium' | 'low'
): { suppressed: boolean; reason?: string; confidenceScore: number } {
  let score = baseConfidence === 'high' ? 86 : baseConfidence === 'medium' ? 68 : 48;

  // Suppress regex/commented-out findings except explicit secret/sourceMappingURL hints
  if (ruleId !== 'LA-INFO-001' && isCommentOnlyLine(lineText)) {
    return {
      suppressed: true,
      reason: 'Match is inside a source comment rather than executable code.',
      confidenceScore: Math.max(15, score - 40),
    };
  }

  // Test/fixture files lower priority
  if (isLikelyTestOrFixtureFile(fileName)) {
    score -= 22;
  }

  // Suppress obvious static empty/constant assignments for innerHTML
  if (ruleId === 'LA-XSS-001' && /\.\s*(?:innerHTML|outerHTML)\s*=\s*['"][^${}<>]{0,20}['"]/.test(lineText)) {
    return {
      suppressed: true,
      reason: 'Assigned value appears to be a short static string literal.',
      confidenceScore: 22,
    };
  }

  // Suppress safe DOMPurify usage right on the same line
  if ((ruleId === 'LA-XSS-001' || ruleId === 'LA-XSS-002') && /DOMPurify\.sanitize\s*\(/i.test(lineText)) {
    return {
      suppressed: true,
      reason: 'Line invokes DOMPurify.sanitize() before rendering markup.',
      confidenceScore: 20,
    };
  }

  // Suppress placeholder 169.254.169.254 in explanatory error messages
  if (ruleId === 'LA-SSRF-001' && /block|reject|deny|ssrf|disallow/i.test(lineText)) {
    return {
      suppressed: true,
      reason: 'Context indicates defensive SSRF blocklist rule rather than outbound call.',
      confidenceScore: 18,
    };
  }

  return {
    suppressed: false,
    confidenceScore: Math.min(99, Math.max(10, score)),
  };
}

// Pure Scan Diff / Drift comparison engine for comparing two ScanReport snapshots

import type { ScanDiffResult, ScanReport } from './types';

function findingKey(f: { ruleId: string; file: string; evidenceMasked: string }): string {
  // Normalize whitespace and exclude line numbers so minor refactors don't cause false churn
  const normEvidence = f.evidenceMasked.replace(/\s+/g, ' ').trim().slice(0, 80);
  return `${f.ruleId}::${f.file}::${normEvidence}`;
}

export function diffScanReports(baseline: ScanReport, current: ScanReport): ScanDiffResult {
  const baseActive = baseline.findings.filter((f) => !f.suppressed);
  const currActive = current.findings.filter((f) => !f.suppressed);

  const baseMap = new Map(baseActive.map((f) => [findingKey(f), f]));
  const currMap = new Map(currActive.map((f) => [findingKey(f), f]));

  const newFindings = currActive.filter((f) => !baseMap.has(findingKey(f)));
  const resolvedFindings = baseActive.filter((f) => !currMap.has(findingKey(f)));
  const unchangedCount = currActive.length - newFindings.length;

  const baseEp = new Set(baseline.endpoints.map((e) => e.value));
  const currEp = new Set(current.endpoints.map((e) => e.value));
  const addedEndpoints = [...currEp].filter((e) => !baseEp.has(e)).sort();
  const removedEndpoints = [...baseEp].filter((e) => !currEp.has(e)).sort();

  const baseSub = new Set(baseline.subdomains.map((s) => s.hostname));
  const currSub = new Set(current.subdomains.map((s) => s.hostname));
  const addedSubdomains = [...currSub].filter((s) => !baseSub.has(s)).sort();
  const removedSubdomains = [...baseSub].filter((s) => !currSub.has(s)).sort();

  const baseTp = new Set(baseline.thirdParty.map((t) => t.domain));
  const currTp = new Set(current.thirdParty.map((t) => t.domain));
  const addedThirdParty = [...currTp].filter((t) => !baseTp.has(t)).sort();
  const removedThirdParty = [...baseTp].filter((t) => !currTp.has(t)).sort();

  const baseLibs = new Map((baseline.libraries ?? []).map((l) => [l.name.toLowerCase(), l]));
  const currLibs = new Map((current.libraries ?? []).map((l) => [l.name.toLowerCase(), l]));
  const libraryChanges: ScanDiffResult['libraryChanges'] = [];

  for (const [key, cLib] of currLibs.entries()) {
    const bLib = baseLibs.get(key);
    if (!bLib) {
      libraryChanges.push({ name: cLib.name, before: null, after: cLib.version, change: 'added' });
    } else if (bLib.version !== cLib.version) {
      libraryChanges.push({ name: cLib.name, before: bLib.version, after: cLib.version, change: 'updated' });
    }
  }
  for (const [key, bLib] of baseLibs.entries()) {
    if (!currLibs.has(key)) {
      libraryChanges.push({ name: bLib.name, before: bLib.version, after: null, change: 'removed' });
    }
  }

  return {
    baselineId: baseline.id,
    currentId: current.id,
    newFindings,
    resolvedFindings,
    unchangedCount,
    addedEndpoints,
    removedEndpoints,
    addedSubdomains,
    removedSubdomains,
    addedThirdParty,
    removedThirdParty,
    libraryChanges,
  };
}

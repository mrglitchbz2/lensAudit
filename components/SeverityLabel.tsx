import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { Severity } from '@/lib/types';

const CONFIG: Record<
  Severity,
  { label: string; colorClass: string; icon: typeof AlertOctagon }
> = {
  critical: { label: 'Critical', colorClass: 'text-red-700', icon: AlertOctagon },
  high: { label: 'High', colorClass: 'text-orange-700', icon: ShieldAlert },
  medium: { label: 'Medium', colorClass: 'text-amber-700', icon: AlertTriangle },
  low: { label: 'Low', colorClass: 'text-blue-700', icon: Info },
  info: { label: 'Info', colorClass: 'text-slate-600', icon: CheckCircle2 },
};

export function SeverityLabel({ severity }: { severity: Severity }) {
  const cfg = CONFIG[severity];
  const Icon = cfg.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold whitespace-nowrap ${cfg.colorClass}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {cfg.label}
    </span>
  );
}

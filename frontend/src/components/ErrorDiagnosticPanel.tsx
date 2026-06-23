import { AlertTriangle, ChevronRight, Wrench } from 'lucide-react';
import type { ConnectivityDiagnostic } from '../types';

interface Props {
  diagnostic: ConnectivityDiagnostic;
}

export function ErrorDiagnosticPanel({ diagnostic }: Props) {
  return (
    <div className="mt-4 rounded-xl border border-red-500/20 bg-red-500/5 p-4">
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
        <div className="min-w-0 flex-1">
          <p className="font-semibold text-red-300">{diagnostic.title}</p>
          <p className="mt-1 text-sm text-surface-300">{diagnostic.message}</p>
        </div>
      </div>
      <div className="mt-3 border-t border-red-500/10 pt-3">
        <p className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-surface-400">
          <Wrench className="h-3.5 w-3.5" /> Acciones sugeridas
        </p>
        <ul className="space-y-1.5">
          {diagnostic.suggestions.map((suggestion) => (
            <li key={suggestion} className="flex gap-2 text-sm text-surface-300">
              <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              {suggestion}
            </li>
          ))}
        </ul>
        <details className="mt-3 text-xs text-surface-500">
          <summary className="cursor-pointer select-none">Detalle técnico</summary>
          <code className="mt-2 block break-all rounded-lg bg-black/20 p-2 text-surface-400">
            {diagnostic.technical_detail}
          </code>
        </details>
      </div>
    </div>
  );
}

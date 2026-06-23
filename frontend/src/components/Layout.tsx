import { Activity, Radio, RotateCcw, ShieldCheck } from 'lucide-react';
import { FONT_SCALE_OPTIONS, THEMES, type ThemeId } from '../config/themes';
import { useTheme } from '../hooks/useTheme';
import type { ConnectivitySnapshot } from '../types';

interface Props {
  snapshot?: ConnectivitySnapshot;
  webSocketConnected: boolean;
  children: React.ReactNode;
}

const statusClass: Record<string, string> = {
  online: 'active',
  mock: 'pending',
  degraded: 'pending',
  offline: 'disconnected',
  unconfigured: 'disconnected',
  pending: 'pending',
};

export default function Layout({ snapshot, webSocketConnected, children }: Props) {
  const { theme, fontScale, applyTheme, applyFontScale, reset } = useTheme();

  return (
    <div className="min-h-screen w-full bg-surface-950 text-surface-100">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-72 flex-col border-r border-surface-800 bg-surface-950/95 p-5 backdrop-blur-xl lg:flex">
        <div className="flex items-center gap-3 border-b border-surface-800 pb-5">
          <div className="rounded-xl bg-brand-500/15 p-2.5"><ShieldCheck className="h-7 w-7 text-brand-400" /></div>
          <div>
            <p className="font-bold tracking-tight">NetShield</p>
            <p className="text-xs text-surface-400">Connectivity Lab</p>
          </div>
        </div>

        <nav className="mt-6 flex-1 overflow-y-auto">
          <p className="mb-3 text-xs font-semibold uppercase tracking-[0.18em] text-surface-500">Integraciones</p>
          <div className="space-y-1">
            {snapshot?.services.map((service) => (
              <a key={service.service} href={`#${service.service}`} className="sidebar-link flex items-center gap-3 rounded-lg px-3 py-2.5">
                <span className={`status-dot ${statusClass[service.status]}`} />
                <span className="truncate text-sm">{service.label}</span>
                {service.mode === 'mock' && <span className="ml-auto text-[10px] font-semibold text-amber-400">MOCK</span>}
              </a>
            ))}
          </div>
        </nav>

        <div className="space-y-4 border-t border-surface-800 pt-5">
          <div>
            <label className="mb-1.5 block text-xs text-surface-400" htmlFor="theme">Tema</label>
            <select id="theme" value={theme} onChange={(event) => applyTheme(event.target.value as ThemeId)} className="input w-full text-sm">
              {THEMES.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
            </select>
          </div>
          <div>
            <label className="mb-1.5 block text-xs text-surface-400" htmlFor="font-scale">Tipografía</label>
            <select id="font-scale" value={fontScale} onChange={(event) => applyFontScale(Number(event.target.value))} className="input w-full text-sm">
              {FONT_SCALE_OPTIONS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
          </div>
          <button type="button" className="btn btn-ghost w-full" onClick={reset}><RotateCcw className="h-4 w-4" /> Restaurar apariencia</button>
        </div>
      </aside>

      <div className="lg:pl-72">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-surface-800 bg-surface-950/85 px-4 backdrop-blur-xl sm:px-8">
          <div className="flex items-center gap-3">
            <Activity className="h-5 w-5 text-brand-400" />
            <div>
              <h1 className="text-sm font-semibold sm:text-base">Centro de conectividad</h1>
              <p className="hidden text-xs text-surface-500 sm:block">Observabilidad de herramientas de ciberseguridad</p>
            </div>
          </div>
          <div className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs ${webSocketConnected ? 'border-emerald-500/20 bg-emerald-500/10 text-emerald-400' : 'border-red-500/20 bg-red-500/10 text-red-400'}`}>
            <Radio className="h-3.5 w-3.5" /> {webSocketConnected ? 'Tiempo real activo' : 'Reconectando'}
          </div>
        </header>
        <main className="p-4 sm:p-8">{children}</main>
      </div>
    </div>
  );
}

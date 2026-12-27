import {
  Activity,
  Gauge,
  LayoutDashboard,
  Link2,
  Network,
  Settings,
  ShieldAlert,
  ShieldBan,
  Stethoscope,
  X,
} from 'lucide-react';
import type { ComponentType } from 'react';
import type { NavPage } from '../types';

interface SidebarProps {
  activePage: NavPage;
  onSelect: (page: NavPage) => void;
  proxyRunning: boolean;
  adblockEnabled: boolean;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{ id: NavPage; label: string; icon: ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'proxy', label: 'Proxy Manager', icon: Network },
  { id: 'monitor', label: 'Network Monitor', icon: Activity },
  { id: 'speedtest', label: 'Speed Test', icon: Gauge },
  { id: 'connections', label: 'Connections', icon: Link2 },
  { id: 'adblock', label: 'AX AdBlock', icon: ShieldBan },
  { id: 'redirect-guard', label: 'Redirect Guard', icon: ShieldAlert },
  { id: 'diagnostics', label: 'Diagnostics', icon: Stethoscope },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Sidebar({
  activePage,
  onSelect,
  proxyRunning,
  adblockEnabled,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const navContent = (
    <div className="flex h-full flex-col bg-[#080E1A] border-r border-slate-800/80">
      <div className="flex h-16 items-center justify-between px-5 border-b border-slate-800/70">
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-gradient-to-br from-cyan-500 to-blue-600 text-slate-950 font-bold text-sm tracking-tight">
            AX
          </div>
          <span className="font-semibold text-[15px] tracking-tight text-white whitespace-nowrap truncate">
            AX Gateway
          </span>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="lg:hidden rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav aria-label="Main navigation" className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activePage === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelect(item.id);
                onCloseMobile();
              }}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap ${
                isActive
                  ? 'bg-[#12203A] text-cyan-300 border border-cyan-500/25'
                  : 'text-slate-400 border border-transparent hover:bg-[#0F192D] hover:text-slate-100'
              }`}
            >
              <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-slate-500'}`} />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="border-t border-slate-800/70 px-5 py-4 text-xs text-slate-400 space-y-1.5">
        <div className="flex items-center justify-between">
          <span>Proxy Engine</span>
          <span className={proxyRunning ? 'text-cyan-300 font-medium' : 'text-amber-300 font-medium'}>
            {proxyRunning ? 'Active' : 'Stopped'}
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span>AX AdBlock</span>
          <span className={adblockEnabled ? 'text-blue-300 font-medium' : 'text-slate-500'}>
            {adblockEnabled ? 'Enabled' : 'Off'}
          </span>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block lg:w-60 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen">
        {navContent}
      </aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 max-w-[82vw] h-full">{navContent}</div>
          <button
            type="button"
            aria-label="Dismiss navigation backdrop"
            className="flex-1 bg-black/70"
            onClick={onCloseMobile}
          />
        </div>
      )}
    </>
  );
}

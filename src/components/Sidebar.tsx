import { Activity, ArrowLeftRight, Globe, ShieldAlert } from 'lucide-react';
import type { ViewTab } from '../types';

interface SidebarProps {
  activeView: ViewTab;
  alertCount: number;
  onSelectView: (view: ViewTab) => void;
}

const NAV_ITEMS: Array<{ id: ViewTab; label: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'packets', label: 'Packet explorer', icon: ArrowLeftRight },
  { id: 'alerts', label: 'Security alerts', icon: ShieldAlert },
  { id: 'networks', label: 'Networks & API', icon: Globe },
];

export function Sidebar({ activeView, alertCount, onSelectView }: SidebarProps) {
  return (
    <aside className="w-full lg:w-60 lg:fixed lg:inset-y-0 lg:left-0 bg-[#111A2B] border-b lg:border-b-0 lg:border-r border-[#233248] flex flex-col z-20">
      <div className="px-5 py-4 lg:py-6 flex items-center justify-between lg:justify-start gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-[#163838] border border-[#29635F] text-[#2DD4BF] grid place-items-center shrink-0">
            <Activity className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <div className="text-base font-bold tracking-tight text-[#E6EDF6] whitespace-nowrap">
              NetTraffic
            </div>
            <div className="text-[11px] font-medium text-[#8FA2B8] tracking-wide">
              Packet Analyzer
            </div>
          </div>
        </div>
      </div>

      <nav
        aria-label="Primary navigation"
        className="px-3 pb-3 lg:pb-0 flex lg:flex-col gap-1 overflow-x-auto"
      >
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectView(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 text-left ${
                isActive
                  ? 'bg-[#163838] text-[#7FF2E2] border border-[#29635F]'
                  : 'text-[#9CB0C9] border border-transparent hover:bg-[#19263D] hover:text-[#E6EDF6]'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span className="flex-1">{item.label}</span>
              {item.id === 'alerts' && alertCount > 0 && (
                <span className="text-xs font-mono tabular-nums text-[#FCA5A5] font-semibold">
                  {alertCount.toLocaleString()}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="hidden lg:block mt-auto px-5 py-4 border-t border-[#233248] text-xs text-[#8FA2B8]">
        <div className="font-semibold text-[#D6E1EE]">Multi-network ingest</div>
        <div className="mt-0.5">Metadata only · IPv4 &amp; IPv6</div>
      </div>
    </aside>
  );
}

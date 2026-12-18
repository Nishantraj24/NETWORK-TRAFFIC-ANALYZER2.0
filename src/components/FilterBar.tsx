import { Search, X } from 'lucide-react';
import type { FilterState } from '../types';

interface FilterBarProps {
  draftFilters: FilterState;
  networks: string[];
  onChangeDraft: (next: FilterState) => void;
  onApply: () => void;
  onClear: () => void;
}

const PROTOCOLS = ['TCP', 'UDP', 'DNS', 'HTTP', 'ICMP', 'TLS', 'OTHER'];

export function FilterBar({
  draftFilters,
  networks,
  onChangeDraft,
  onApply,
  onClear,
}: FilterBarProps) {
  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      onApply();
    }
  };

  return (
    <section
      aria-label="Traffic filters"
      className="bg-[#111A2B] border border-[#233248] rounded-xl p-4 mb-6"
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-3 items-end">
        <label className="lg:col-span-2 flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
          <span>Data source</span>
          <select
            value={draftFilters.source}
            onChange={(e) => onChangeDraft({ ...draftFilters, source: e.target.value })}
            className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm text-[#E6EDF6] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
          >
            <option value="">All sources</option>
            <option value="demo">Synthetic demo</option>
            <option value="live">Live / API ingest</option>
          </select>
        </label>

        <label className="lg:col-span-2 flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
          <span>Protocol</span>
          <select
            value={draftFilters.protocol}
            onChange={(e) => onChangeDraft({ ...draftFilters, protocol: e.target.value })}
            className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm text-[#E6EDF6] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
          >
            <option value="">All protocols</option>
            {PROTOCOLS.map((proto) => (
              <option key={proto} value={proto}>
                {proto}
              </option>
            ))}
          </select>
        </label>

        <label className="lg:col-span-2 flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
          <span>Network</span>
          <select
            value={draftFilters.network}
            onChange={(e) => onChangeDraft({ ...draftFilters, network: e.target.value })}
            className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm text-[#E6EDF6] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
          >
            <option value="">All networks</option>
            {networks.map((net) => (
              <option key={net} value={net}>
                {net}
              </option>
            ))}
          </select>
        </label>

        <label className="lg:col-span-3 flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
          <span>IP or CIDR subnet</span>
          <input
            type="text"
            value={draftFilters.ip}
            onChange={(e) => onChangeDraft({ ...draftFilters, ip: e.target.value })}
            onKeyDown={handleKeyDown}
            placeholder="192.0.2.0/24 or 2001:db8::/32"
            maxLength={49}
            className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono text-[#E6EDF6] placeholder:text-[#667B96] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
          />
        </label>

        <label className="lg:col-span-1 flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
          <span>Port</span>
          <input
            type="number"
            min={0}
            max={65535}
            value={draftFilters.port}
            onChange={(e) => onChangeDraft({ ...draftFilters, port: e.target.value })}
            onKeyDown={handleKeyDown}
            placeholder="Any"
            className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono text-[#E6EDF6] placeholder:text-[#667B96] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
          />
        </label>

        <div className="lg:col-span-2 flex items-center gap-2">
          <button
            type="button"
            onClick={onApply}
            className="flex-1 h-10 px-4 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-sm font-semibold text-[#E6EDF6] inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
          >
            <Search className="w-3.5 h-3.5" />
            Apply
          </button>
          <button
            type="button"
            onClick={onClear}
            className="h-10 px-3 rounded-lg hover:bg-[#19263D] text-sm font-medium text-[#9CB0C9] hover:text-[#E6EDF6] inline-flex items-center justify-center gap-1 whitespace-nowrap shrink-0 transition-colors"
            title="Clear all filters"
          >
            <X className="w-4 h-4" />
            Clear
          </button>
        </div>
      </div>
    </section>
  );
}

import { useCallback, useEffect, useState } from 'react';
import { Download, Play, RefreshCw } from 'lucide-react';
import {
  buildFilterQueryString,
  fetchState,
  resetTraffic,
  runDemoScenario,
} from './api';
import { AlertsView } from './components/AlertsView';
import { FilterBar } from './components/FilterBar';
import { AlertDetailDialog, DemoDialog, PacketDetailDialog } from './components/Modals';
import { NetworksApiView } from './components/NetworksApiView';
import { OverviewView } from './components/OverviewView';
import { PacketExplorerView } from './components/PacketExplorerView';
import { Sidebar } from './components/Sidebar';
import type { AlertItem, AnalyzerState, FilterState, PacketItem, ViewTab } from './types';

const EMPTY_FILTERS: FilterState = {
  source: '',
  protocol: '',
  network: '',
  ip: '',
  port: '',
  search: '',
};

const VIEW_META: Record<ViewTab, { crumb: string; title: string; subtitle: string }> = {
  overview: {
    crumb: 'Overview',
    title: 'Traffic overview',
    subtitle: 'Monitor packet activity across all connected networks and investigate suspicious patterns.',
  },
  packets: {
    crumb: 'Packet explorer',
    title: 'Packet explorer',
    subtitle: 'Inspect, search, and filter retained IPv4 and IPv6 packet metadata.',
  },
  alerts: {
    crumb: 'Security alerts',
    title: 'Security alerts',
    subtitle: 'Triage explainable network anomalies and configure rolling-window detection rules.',
  },
  networks: {
    crumb: 'Networks & API',
    title: 'Networks & API integration',
    subtitle: 'Stream packet metadata from any LAN, cloud VPC, or remote host over HTTP/HTTPS.',
  },
};

export default function App() {
  const [activeView, setActiveView] = useState<ViewTab>('overview');
  const [draftFilters, setDraftFilters] = useState<FilterState>(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState<FilterState>(EMPTY_FILTERS);
  const [packetLimit, setPacketLimit] = useState(100);
  const [data, setData] = useState<AnalyzerState | null>(null);
  const [loading, setLoading] = useState(true);
  const [connected, setConnected] = useState(true);
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(null);
  const [demoOpen, setDemoOpen] = useState(false);
  const [demoBusy, setDemoBusy] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);
  const [selectedPacket, setSelectedPacket] = useState<PacketItem | null>(null);

  const showNotice = useCallback((text: string, error = false) => {
    setNotice({ text, error });
  }, []);

  const refresh = useCallback(async () => {
    try {
      const next = await fetchState(appliedFilters, packetLimit);
      setData(next);
      setConnected(true);
    } catch (err) {
      setConnected(false);
      showNotice(err instanceof Error ? err.message : 'Unable to reach analyzer server', true);
    } finally {
      setLoading(false);
    }
  }, [appliedFilters, packetLimit, showNotice]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // Real-time Server-Sent Events stream + 4s fallback poll
  useEffect(() => {
    let source: EventSource | null = null;
    try {
      source = new EventSource('/api/stream');
      source.addEventListener('connected', () => setConnected(true));
      source.addEventListener('update', () => {
        refresh();
      });
      source.onerror = () => {
        setConnected(false);
      };
    } catch {
      // Fallback to interval polling below
    }

    const timer = window.setInterval(refresh, 4000);
    return () => {
      source?.close();
      window.clearInterval(timer);
    };
  }, [refresh]);

  const handleApplyFilters = () => {
    const portVal = draftFilters.port.trim();
    if (portVal && (!Number.isInteger(Number(portVal)) || Number(portVal) < 0 || Number(portVal) > 65535)) {
      showNotice('Port must be an integer between 0 and 65535.', true);
      return;
    }
    setNotice(null);
    setAppliedFilters({ ...draftFilters });
  };

  const handleClearFilters = () => {
    setNotice(null);
    setDraftFilters(EMPTY_FILTERS);
    setAppliedFilters(EMPTY_FILTERS);
  };

  const handleFilterIp = (ip: string) => {
    const next = { ...EMPTY_FILTERS, ip };
    setDraftFilters(next);
    setAppliedFilters(next);
    setActiveView('packets');
  };

  const handleFilterNetwork = (network: string) => {
    const next = { ...EMPTY_FILTERS, network };
    setDraftFilters(next);
    setAppliedFilters(next);
    setActiveView('packets');
  };

  const handleRunScenario = async (scenario: string) => {
    if (demoBusy) return;
    setDemoBusy(true);
    setDemoOpen(false);
    const nextFilters = { ...EMPTY_FILTERS, source: 'demo' };
    setDraftFilters(nextFilters);
    setAppliedFilters(nextFilters);
    setActiveView('overview');

    try {
      const sequence = scenario === 'all' ? ['baseline', 'spike', 'scan', 'watched'] : [scenario];
      let totalPackets = 0;
      let totalAlerts = 0;
      for (const item of sequence) {
        showNotice(`Simulating ${item} scenario…`);
        const res = await runDemoScenario(item);
        totalPackets += res.accepted;
        totalAlerts += res.alerts_created;
        await refresh();
        if (sequence.length > 1) {
          await new Promise((r) => setTimeout(r, 600));
        }
      }
      showNotice(
        `Simulation complete: ${totalPackets.toLocaleString()} fictional packets and ${totalAlerts.toLocaleString()} new alerts.`,
      );
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Simulation failed', true);
    } finally {
      setDemoBusy(false);
    }
  };

  const handleReset = async (scope: 'demo' | 'all') => {
    setDemoBusy(true);
    try {
      const res = await resetTraffic(scope);
      setDemoOpen(false);
      showNotice(
        scope === 'demo'
          ? `Removed ${res.removed.toLocaleString()} synthetic demo packets; live traffic preserved.`
          : `Cleared ${res.removed.toLocaleString()} traffic records.`,
      );
      await refresh();
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Reset failed', true);
    } finally {
      setDemoBusy(false);
    }
  };

  const filterQs = buildFilterQueryString(appliedFilters);
  const discoveredNetworks = (data?.networks ?? []).map((n) => n.network);
  const meta = VIEW_META[activeView];

  return (
    <div className="min-h-screen bg-[#0B111E] text-[#E6EDF6]">
      <Sidebar
        activeView={activeView}
        alertCount={data?.totals.alerts ?? 0}
        onSelectView={setActiveView}
      />

      <main className="lg:pl-60 flex flex-col min-h-screen">
        {/* Top Bar Contract: Breadcrumb — Live Connection & Refresh — Primary Action */}
        <header className="h-16 bg-[#111A2B] border-b border-[#233248] px-4 sm:px-8 flex items-center justify-between gap-4 sticky top-0 z-10">
          <div className="text-sm text-[#8FA2B8] whitespace-nowrap truncate">
            Workspace <span className="mx-2 text-[#4F627A]">/</span>{' '}
            <strong className="font-semibold text-[#E6EDF6]">{meta.crumb}</strong>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <span
              className={`inline-flex items-center gap-2 text-xs font-medium whitespace-nowrap ${
                connected ? 'text-[#7FF2E2]' : 'text-[#FCA5A5]'
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full ${connected ? 'bg-[#2DD4BF]' : 'bg-[#EF4444]'}`}
                aria-hidden="true"
              />
              {connected ? 'Live stream' : 'Reconnecting'}
            </span>

            <button
              type="button"
              onClick={refresh}
              className="h-9 px-3 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-semibold text-[#E6EDF6] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>
        </header>

        <div className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-8 py-6">
          {/* Page Header & Exports */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-6">
            <div>
              <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-[#E6EDF6] text-balance">
                {meta.title}
              </h1>
              <p className="text-sm text-[#9CB0C9] mt-1">{meta.subtitle}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <a
                href={`/api/report?${filterQs}`}
                className="h-10 px-3.5 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-semibold text-[#E6EDF6] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                Summary JSON
              </a>
              <a
                href={`/api/export?${filterQs}`}
                className="h-10 px-3.5 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-semibold text-[#E6EDF6] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                Export CSV
              </a>
              <button
                type="button"
                disabled={demoBusy}
                onClick={() => setDemoOpen(true)}
                className="h-10 px-4 rounded-lg bg-[#2DD4BF] hover:bg-[#5EEAD4] disabled:opacity-60 text-[#082420] text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                Run simulation
              </button>
            </div>
          </div>

          {notice && (
            <div
              role="status"
              className={`mb-5 px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-4 ${
                notice.error
                  ? 'bg-[#352432] border-[#6A394D] text-[#FFB4BC]'
                  : 'bg-[#163838] border-[#29635F] text-[#B6F7EE]'
              }`}
            >
              <span>{notice.text}</span>
              <button
                type="button"
                onClick={() => setNotice(null)}
                className="font-semibold underline underline-offset-2 shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {activeView !== 'networks' && (
            <FilterBar
              draftFilters={draftFilters}
              networks={discoveredNetworks}
              onChangeDraft={setDraftFilters}
              onApply={handleApplyFilters}
              onClear={handleClearFilters}
            />
          )}

          {activeView === 'overview' && (
            <OverviewView
              data={data}
              loading={loading}
              onNavigate={setActiveView}
              onInspectAlert={setSelectedAlert}
              onInspectPacket={setSelectedPacket}
              onOpenDemo={() => setDemoOpen(true)}
            />
          )}

          {activeView === 'packets' && (
            <PacketExplorerView
              data={data}
              limit={packetLimit}
              searchQuery={draftFilters.search}
              onChangeLimit={setPacketLimit}
              onChangeSearch={(value) => {
                const next = { ...draftFilters, search: value };
                setDraftFilters(next);
                setAppliedFilters((prev) => ({ ...prev, search: value }));
              }}
              onInspectPacket={setSelectedPacket}
            />
          )}

          {activeView === 'alerts' && (
            <AlertsView
              data={data}
              onInspectAlert={setSelectedAlert}
              onRulesUpdated={(msg, err) => {
                showNotice(msg, err);
                if (!err) refresh();
              }}
            />
          )}

          {activeView === 'networks' && (
            <NetworksApiView
              data={data}
              onFilterNetwork={handleFilterNetwork}
              onNotify={(msg, err) => {
                showNotice(msg, err);
                if (!err) refresh();
              }}
            />
          )}

          <footer className="mt-10 pt-5 border-t border-[#1C2A42] text-center text-xs text-[#7F93AC]">
            NetTraffic Analyzer · Metadata-only network telemetry &amp; explainable anomaly detection
          </footer>
        </div>
      </main>

      <DemoDialog
        open={demoOpen}
        busy={demoBusy}
        onClose={() => setDemoOpen(false)}
        onRunScenario={handleRunScenario}
        onReset={handleReset}
      />

      <AlertDetailDialog
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onFilterIp={handleFilterIp}
      />

      <PacketDetailDialog
        packet={selectedPacket}
        onClose={() => setSelectedPacket(null)}
        onFilterIp={handleFilterIp}
      />
    </div>
  );
}

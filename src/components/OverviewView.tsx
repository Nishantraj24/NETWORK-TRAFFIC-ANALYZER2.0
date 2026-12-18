import { ArrowRight, Play } from 'lucide-react';
import { formatBytes } from '../api';
import type { AlertItem, AnalyzerState, PacketItem, ViewTab } from '../types';

interface OverviewViewProps {
  data: AnalyzerState | null;
  loading: boolean;
  onNavigate: (view: ViewTab) => void;
  onInspectAlert: (alert: AlertItem) => void;
  onInspectPacket: (packet: PacketItem) => void;
  onOpenDemo: () => void;
}

export function OverviewView({
  data,
  loading,
  onNavigate,
  onInspectAlert,
  onInspectPacket,
  onOpenDemo,
}: OverviewViewProps) {
  const totals = data?.totals ?? {
    packets: 0,
    bytes: 0,
    active_ips: 0,
    active_networks: 0,
    alerts: 0,
    high: 0,
  };
  const timeline = data?.timeline ?? [];
  const protocols = data?.protocols ?? [];
  const topIps = data?.top_ips ?? [];
  const networks = data?.networks ?? [];
  const recentAlerts = (data?.alerts ?? []).slice(0, 4);
  const recentPackets = (data?.packets ?? []).slice(0, 7);

  // Build 24 normalized 5-second timeline buckets
  const buckets = (() => {
    if (!timeline.length) return [];
    const lastBucket = timeline[timeline.length - 1].bucket;
    const firstBucket = lastBucket - 115;
    const lookup = new Map(timeline.map((item) => [item.bucket, item.count]));
    return Array.from({ length: 24 }, (_, idx) => {
      const bucket = firstBucket + idx * 5;
      return { bucket, count: lookup.get(bucket) ?? 0 };
    });
  })();

  const maxBucket = Math.max(4, ...buckets.map((b) => b.count));

  return (
    <div className="space-y-6">
      {/* KPI Summary Strip */}
      <section aria-label="Key metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
          <div className="text-xs font-medium text-[#9CB0C9]">Captured packets</div>
          <div className="mt-2 text-3xl font-bold tracking-tight tabular-nums text-[#E6EDF6]">
            {loading && !data ? '—' : totals.packets.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-[#7F93AC]">
            Across {totals.active_networks.toLocaleString()} {totals.active_networks === 1 ? 'network' : 'networks'}
          </div>
        </article>

        <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
          <div className="text-xs font-medium text-[#9CB0C9]">Traffic volume</div>
          <div className="mt-2 text-3xl font-bold tracking-tight tabular-nums text-[#E6EDF6]">
            {loading && !data ? '—' : formatBytes(totals.bytes)}
          </div>
          <div className="mt-1.5 text-xs text-[#7F93AC]">Combined frame sizes</div>
        </article>

        <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
          <div className="text-xs font-medium text-[#9CB0C9]">Active source IPs</div>
          <div className="mt-2 text-3xl font-bold tracking-tight tabular-nums text-[#E6EDF6]">
            {loading && !data ? '—' : totals.active_ips.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-[#7F93AC]">Unique IPv4 &amp; IPv6 senders</div>
        </article>

        <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
          <div className="text-xs font-medium text-[#9CB0C9]">Security alerts</div>
          <div className="mt-2 text-3xl font-bold tracking-tight tabular-nums text-[#FCA5A5]">
            {loading && !data ? '—' : totals.alerts.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-[#9CB0C9] tabular-nums">
            {totals.high.toLocaleString()} high-severity findings
          </div>
        </article>
      </section>

      {/* Activity Chart & Protocol Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <article className="lg:col-span-7 bg-[#111A2B] border border-[#233248] rounded-xl p-5 flex flex-col">
          <div className="flex items-start justify-between gap-4 mb-5">
            <div>
              <h2 className="text-base font-semibold text-[#E6EDF6]">Traffic activity</h2>
              <p className="text-xs text-[#9CB0C9] mt-0.5">Packets grouped by 5-second observation bucket</p>
            </div>
            <span className="text-xs font-mono text-[#7FF2E2]">5s buckets</span>
          </div>

          {buckets.length === 0 ? (
            <div className="flex-1 min-h-[190px] border border-dashed border-[#233248] rounded-lg flex flex-col items-center justify-center p-6 text-center">
              <p className="text-sm text-[#9CB0C9]">No traffic recorded yet.</p>
              <button
                type="button"
                onClick={onOpenDemo}
                className="mt-3 px-4 py-2 rounded-lg bg-[#2DD4BF] hover:bg-[#5EEAD4] text-[#082420] text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                Run simulation
              </button>
            </div>
          ) : (
            <div className="flex-1 flex flex-col justify-end">
              <div className="h-44 flex items-end gap-1.5 pt-4 border-b border-[#233248]">
                {buckets.map((item) => {
                  const pct = Math.max(item.count > 0 ? 4 : 0, Math.round((item.count / maxBucket) * 100));
                  const timeStr = new Date(item.bucket * 1000).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                  });
                  return (
                    <div
                      key={item.bucket}
                      className="flex-1 h-full flex items-end group relative"
                      title={`${timeStr}: ${item.count.toLocaleString()} packets`}
                    >
                      <div
                        className="w-full rounded-t bg-[#2DD4BF]/85 group-hover:bg-[#5EEAD4] transition-colors"
                        style={{ height: `${pct}%` }}
                      />
                    </div>
                  );
                })}
              </div>
              <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-[#8FA2B8] pt-2">
                <span>
                  {new Date(buckets[0].bucket * 1000).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                  })}
                </span>
                <span>
                  {new Date(buckets[12].bucket * 1000).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                  })}
                </span>
                <span>
                  {new Date(buckets[buckets.length - 1].bucket * 1000).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                  })}
                </span>
              </div>
            </div>
          )}
        </article>

        <article className="lg:col-span-5 bg-[#111A2B] border border-[#233248] rounded-xl p-5 flex flex-col">
          <div className="mb-5">
            <h2 className="text-base font-semibold text-[#E6EDF6]">Protocol distribution</h2>
            <p className="text-xs text-[#9CB0C9] mt-0.5">Share of filtered packets</p>
          </div>

          {protocols.length === 0 ? (
            <div className="flex-1 min-h-[190px] border border-dashed border-[#233248] rounded-lg flex items-center justify-center text-sm text-[#9CB0C9]">
              No protocol data available.
            </div>
          ) : (
            <div className="space-y-3.5">
              {protocols.map((row) => {
                const share = totals.packets > 0 ? Math.round((row.count / totals.packets) * 100) : 0;
                return (
                  <div key={row.protocol} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono font-medium text-[#E6EDF6]">{row.protocol}</span>
                      <span className="tabular-nums text-[#9CB0C9]">
                        {row.count.toLocaleString()} · {share}%
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-[#1C2A42] overflow-hidden">
                      <div
                        className="h-full rounded-full bg-[#2DD4BF]"
                        style={{ width: `${Math.max(share, 2)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </article>
      </div>

      {/* Top Sources, Network Segments, and Recent Detections */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <article className="lg:col-span-6 bg-[#111A2B] border border-[#233248] rounded-xl p-5">
          <div className="flex items-start justify-between gap-4 mb-4">
            <div>
              <h2 className="text-base font-semibold text-[#E6EDF6]">Top source IPs &amp; networks</h2>
              <p className="text-xs text-[#9CB0C9] mt-0.5">Ranked by packet count</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('networks')}
              className="text-xs font-semibold text-[#2DD4BF] hover:text-[#7FF2E2] inline-flex items-center gap-1 whitespace-nowrap"
            >
              Networks
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {topIps.length === 0 ? (
            <div className="py-10 border border-dashed border-[#233248] rounded-lg text-center text-sm text-[#9CB0C9]">
              No active source IPs yet.
            </div>
          ) : (
            <div className="space-y-3">
              {topIps.map((row) => {
                const maxIpCount = topIps[0]?.count || 1;
                const width = Math.max(4, Math.round((row.count / maxIpCount) * 100));
                return (
                  <div key={row.ip} className="grid grid-cols-12 items-center gap-3 text-xs">
                    <span className="col-span-5 font-mono text-[#E6EDF6] truncate" title={row.ip}>
                      {row.ip}
                    </span>
                    <div className="col-span-4 h-2 rounded-full bg-[#1C2A42] overflow-hidden">
                      <div className="h-full rounded-full bg-[#60A5FA]" style={{ width: `${width}%` }} />
                    </div>
                    <span className="col-span-3 text-right font-mono tabular-nums text-[#9CB0C9]">
                      {row.count.toLocaleString()}
                    </span>
                  </div>
                );
              })}

              {networks.length > 0 && (
                <div className="pt-3 mt-3 border-t border-[#233248] flex flex-wrap gap-x-4 gap-y-1 text-xs text-[#9CB0C9]">
                  {networks.slice(0, 4).map((net) => (
                    <span key={net.network} className="tabular-nums">
                      <strong className="font-mono text-[#D6E1EE]">{net.network}</strong>: {net.packets.toLocaleString()} pkts
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </article>

        <article className="lg:col-span-6 bg-[#111A2B] border border-[#233248] rounded-xl p-5">
          <div className="flex items-start justify-between gap-4 mb-4">
            <div>
              <h2 className="text-base font-semibold text-[#E6EDF6]">Recent detections</h2>
              <p className="text-xs text-[#9CB0C9] mt-0.5">Latest rule-based findings</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('alerts')}
              className="text-xs font-semibold text-[#2DD4BF] hover:text-[#7FF2E2] inline-flex items-center gap-1 whitespace-nowrap"
            >
              View all
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {recentAlerts.length === 0 ? (
            <div className="py-10 border border-dashed border-[#233248] rounded-lg text-center text-sm text-[#9CB0C9]">
              No alerts detected. Run a simulation or ingest live traffic.
            </div>
          ) : (
            <div className="divide-y divide-[#233248]">
              {recentAlerts.map((alert) => (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => onInspectAlert(alert)}
                  className="w-full py-3 first:pt-1 last:pb-1 flex items-center justify-between gap-3 text-left hover:bg-[#172338] px-2 -mx-2 rounded-lg transition-colors"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-sm font-medium text-[#E6EDF6]">
                      <span
                        className={`text-xs font-semibold ${
                          alert.severity === 'High' ? 'text-[#FCA5A5]' : 'text-[#FCD34D]'
                        }`}
                      >
                        {alert.severity}
                      </span>
                      <span className="text-[#4F627A]" aria-hidden="true">·</span>
                      <span className="truncate">{alert.title}</span>
                    </div>
                    <div className="mt-0.5 text-xs text-[#9CB0C9] truncate font-mono">
                      {alert.src_ip} · {alert.network} · {alert.evidence}
                    </div>
                  </div>
                  <ArrowRight className="w-4 h-4 text-[#7F93AC] shrink-0" />
                </button>
              ))}
            </div>
          )}
        </article>
      </div>

      {/* Recent Packets Table */}
      <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
        <div className="flex items-start justify-between gap-4 mb-4">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF6]">Recent packets</h2>
            <p className="text-xs text-[#9CB0C9] mt-0.5">Most recent retained metadata records</p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('packets')}
            className="text-xs font-semibold text-[#2DD4BF] hover:text-[#7FF2E2] inline-flex items-center gap-1 whitespace-nowrap"
          >
            Explore packets
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse whitespace-nowrap">
            <thead>
              <tr className="border-b border-[#233248] text-[11px] font-semibold text-[#8FA2B8]">
                <th className="py-2.5 px-3">Time</th>
                <th className="py-2.5 px-3">Network</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Destination IP</th>
                <th className="py-2.5 px-3">Protocol</th>
                <th className="py-2.5 px-3">Ports</th>
                <th className="py-2.5 px-3 text-right">Size</th>
                <th className="py-2.5 px-3">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1C2A42] text-xs">
              {recentPackets.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-[#9CB0C9]">
                    No matching packets. Run a simulation or adjust your filters.
                  </td>
                </tr>
              ) : (
                recentPackets.map((pkt) => (
                  <tr
                    key={pkt.id}
                    onClick={() => onInspectPacket(pkt)}
                    className="hover:bg-[#172338] cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-3 font-mono tabular-nums text-[#9CB0C9]">
                      {new Date(pkt.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#D6E1EE]">{pkt.network}</td>
                    <td className="py-2.5 px-3 font-mono text-[#E6EDF6]">{pkt.src_ip}</td>
                    <td className="py-2.5 px-3 font-mono text-[#E6EDF6]">{pkt.dst_ip}</td>
                    <td className="py-2.5 px-3 font-mono font-medium text-[#7FF2E2]">{pkt.protocol}</td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-[#9CB0C9]">
                      {pkt.src_port ?? '—'} → {pkt.dst_port ?? '—'}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-[#E6EDF6]">
                      {pkt.size.toLocaleString()} B
                    </td>
                    <td className="py-2.5 px-3 text-[#9CB0C9]">
                      {pkt.source === 'demo' ? 'Demo' : 'Live'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </article>
    </div>
  );
}

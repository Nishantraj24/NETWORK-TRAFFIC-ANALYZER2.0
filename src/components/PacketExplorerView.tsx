import { Search } from 'lucide-react';
import type { AnalyzerState, PacketItem } from '../types';

interface PacketExplorerViewProps {
  data: AnalyzerState | null;
  limit: number;
  searchQuery: string;
  onChangeLimit: (limit: number) => void;
  onChangeSearch: (value: string) => void;
  onInspectPacket: (packet: PacketItem) => void;
}

export function PacketExplorerView({
  data,
  limit,
  searchQuery,
  onChangeLimit,
  onChangeSearch,
  onInspectPacket,
}: PacketExplorerViewProps) {
  const packets = data?.packets ?? [];
  const totalPackets = data?.totals.packets ?? 0;
  const retention = data?.retention ?? 20000;

  return (
    <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-5">
        <div>
          <h2 className="text-base font-semibold text-[#E6EDF6]">Packet explorer</h2>
          <p className="text-xs text-[#9CB0C9] mt-0.5 tabular-nums">
            Showing {packets.length.toLocaleString()} of {totalPackets.toLocaleString()} matching records · Retention cap {retention.toLocaleString()}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[#7F93AC] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onChangeSearch(e.target.value)}
              placeholder="Search IP, network, sensor"
              aria-label="Search packets"
              className="h-9 pl-8 pr-3 rounded-lg bg-[#0B111E] border border-[#233248] text-xs text-[#E6EDF6] placeholder:text-[#667B96] w-56 focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-[#9CB0C9]">
            <span>Rows</span>
            <select
              value={limit}
              onChange={(e) => onChangeLimit(Number(e.target.value))}
              className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-2.5 text-xs text-[#E6EDF6] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
            >
              <option value={100}>100</option>
              <option value={250}>250</option>
              <option value={500}>500</option>
            </select>
          </label>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse whitespace-nowrap">
          <thead>
            <tr className="border-b border-[#233248] text-[11px] font-semibold text-[#8FA2B8]">
              <th className="py-2.5 px-3">Time (local)</th>
              <th className="py-2.5 px-3">Network</th>
              <th className="py-2.5 px-3">Sensor</th>
              <th className="py-2.5 px-3">Source IP</th>
              <th className="py-2.5 px-3">Destination IP</th>
              <th className="py-2.5 px-3">Protocol</th>
              <th className="py-2.5 px-3">Ports (src → dst)</th>
              <th className="py-2.5 px-3 text-right">Size</th>
              <th className="py-2.5 px-3">Source</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1C2A42] text-xs">
            {packets.length === 0 ? (
              <tr>
                <td colSpan={9} className="py-12 text-center text-[#9CB0C9]">
                  No matching packets found. Try clearing filters or running a simulation.
                </td>
              </tr>
            ) : (
              packets.map((pkt) => (
                <tr
                  key={pkt.id}
                  onClick={() => onInspectPacket(pkt)}
                  className="hover:bg-[#172338] cursor-pointer transition-colors"
                >
                  <td className="py-2.5 px-3 font-mono tabular-nums text-[#9CB0C9]">
                    {new Date(pkt.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[#D6E1EE]">{pkt.network}</td>
                  <td className="py-2.5 px-3 font-mono text-[#8FA2B8]">{pkt.sensor}</td>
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
  );
}

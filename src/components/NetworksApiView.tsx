import { useState } from 'react';
import { Check, Copy, Download, Send } from 'lucide-react';
import { formatBytes, ingestPacketsJson, ingestTsharkLines } from '../api';
import type { AnalyzerState } from '../types';

interface NetworksApiViewProps {
  data: AnalyzerState | null;
  onFilterNetwork: (network: string) => void;
  onNotify: (message: string, isError?: boolean) => void;
}

export function NetworksApiView({ data, onFilterNetwork, onNotify }: NetworksApiViewProps) {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const networks = data?.networks ?? [];

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [ingestMode, setIngestMode] = useState<'json' | 'tshark'>('json');
  const [srcIp, setSrcIp] = useState('10.42.0.15');
  const [dstIp, setDstIp] = useState('172.16.10.8');
  const [protocol, setProtocol] = useState('TLS');
  const [srcPort, setSrcPort] = useState('52140');
  const [dstPort, setDstPort] = useState('443');
  const [size, setSize] = useState('1280');
  const [networkTag, setNetworkTag] = useState('corp-lan');
  const [sensorTag, setSensorTag] = useState('edge-sensor-1');
  const [tsharkText, setTsharkText] = useState(
    `${Math.floor(Date.now() / 1000)}.120\t192.168.1.50\t\t10.0.0.12\t\t54321\t\t443\t\t1420\teth:ethertype:ip:tcp:tls`,
  );
  const [submitting, setSubmitting] = useState(false);

  const copySnippet = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      onNotify('Clipboard copy failed; select and copy manually.', true);
    }
  };

  const handleManualIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      if (ingestMode === 'json') {
        const res = await ingestPacketsJson({
          network: networkTag.trim() || 'default',
          sensor: sensorTag.trim() || 'web-tester',
          packets: [
            {
              src_ip: srcIp.trim(),
              dst_ip: dstIp.trim(),
              protocol,
              src_port: protocol === 'ICMP' ? null : srcPort ? Number(srcPort) : null,
              dst_port: protocol === 'ICMP' ? null : dstPort ? Number(dstPort) : null,
              size: Number(size),
              timestamp: new Date().toISOString(),
            },
          ],
        });
        onNotify(
          `Ingested ${res.accepted} packet(s) into ${res.networks.join(', ')} (${res.alerts_created} alerts triggered).`,
        );
      } else {
        const lines = tsharkText
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        const res = await ingestTsharkLines(
          lines,
          networkTag.trim() || 'tshark-live',
          sensorTag.trim() || 'tshark',
        );
        onNotify(`Parsed and ingested ${res.accepted} TShark record(s) (${res.alerts_created} alerts triggered).`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ingest failed', true);
    } finally {
      setSubmitting(false);
    }
  };

  const curlJsonExample = `curl -X POST "${origin}/api/ingest" \\
  -H "Content-Type: application/json" \\
  -d '{
    "network": "branch-lan",
    "sensor": "gateway-01",
    "packets": [
      {
        "src_ip": "10.24.8.15",
        "dst_ip": "203.0.113.40",
        "protocol": "TLS",
        "src_port": 51422,
        "dst_port": 443,
        "size": 1240
      }
    ]
  }'`;

  const tsharkCommand = `python live_capture.py --interface 1 --url "${origin}" --network "office-wifi" --seconds 30 --authorized`;

  return (
    <div className="space-y-6">
      {/* Discovered Networks Table */}
      <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
        <div className="mb-4">
          <h2 className="text-base font-semibold text-[#E6EDF6]">Active networks &amp; segments</h2>
          <p className="text-xs text-[#9CB0C9] mt-0.5">
            Automatically grouped by explicit collector network tag or IPv4/IPv6 address scope (private LAN, WAN, documentation, loopback).
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse whitespace-nowrap">
            <thead>
              <tr className="border-b border-[#233248] text-[11px] font-semibold text-[#8FA2B8]">
                <th className="py-2.5 px-3">Network</th>
                <th className="py-2.5 px-3 text-right">Packets</th>
                <th className="py-2.5 px-3 text-right">Volume</th>
                <th className="py-2.5 px-3 text-right">Unique sources</th>
                <th className="py-2.5 px-3 text-right">Alerts</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1C2A42] text-xs">
              {networks.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-[#9CB0C9]">
                    No network traffic captured yet. Send a test packet below or run a simulation.
                  </td>
                </tr>
              ) : (
                networks.map((net) => (
                  <tr key={net.network} className="hover:bg-[#172338] transition-colors">
                    <td className="py-2.5 px-3 font-mono font-medium text-[#E6EDF6]">{net.network}</td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-[#E6EDF6]">
                      {net.packets.toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-[#9CB0C9]">
                      {formatBytes(net.bytes)}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-[#9CB0C9]">
                      {net.sources.toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-[#FCA5A5]">
                      {net.alerts.toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => onFilterNetwork(net.network)}
                        className="text-xs font-semibold text-[#2DD4BF] hover:text-[#7FF2E2]"
                      >
                        Filter traffic
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </article>

      {/* Interactive Cross-Network Ingestion Tester & Universal API Reference */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <article className="lg:col-span-6 bg-[#111A2B] border border-[#233248] rounded-xl p-5">
          <div className="flex items-center justify-between gap-3 mb-4">
            <div>
              <h2 className="text-base font-semibold text-[#E6EDF6]">Live API ingest tester</h2>
              <p className="text-xs text-[#9CB0C9] mt-0.5">
                Inject IPv4/IPv6 packet metadata or raw TShark lines from any network.
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 bg-[#0B111E] border border-[#233248] rounded-lg">
              <button
                type="button"
                onClick={() => setIngestMode('json')}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                  ingestMode === 'json' ? 'bg-[#19263D] text-[#7FF2E2]' : 'text-[#9CB0C9] hover:text-[#E6EDF6]'
                }`}
              >
                JSON packet
              </button>
              <button
                type="button"
                onClick={() => setIngestMode('tshark')}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                  ingestMode === 'tshark' ? 'bg-[#19263D] text-[#7FF2E2]' : 'text-[#9CB0C9] hover:text-[#E6EDF6]'
                }`}
              >
                TShark line
              </button>
            </div>
          </div>

          <form onSubmit={handleManualIngest} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                <span>Network tag</span>
                <input
                  type="text"
                  value={networkTag}
                  onChange={(e) => setNetworkTag(e.target.value)}
                  className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-xs font-mono text-[#E6EDF6]"
                />
              </label>
              <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                <span>Sensor ID</span>
                <input
                  type="text"
                  value={sensorTag}
                  onChange={(e) => setSensorTag(e.target.value)}
                  className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-xs font-mono text-[#E6EDF6]"
                />
              </label>
            </div>

            {ingestMode === 'json' ? (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                    <span>Source IP (IPv4 or IPv6)</span>
                    <input
                      type="text"
                      required
                      value={srcIp}
                      onChange={(e) => setSrcIp(e.target.value)}
                      className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-xs font-mono text-[#E6EDF6]"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                    <span>Destination IP</span>
                    <input
                      type="text"
                      required
                      value={dstIp}
                      onChange={(e) => setDstIp(e.target.value)}
                      className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-xs font-mono text-[#E6EDF6]"
                    />
                  </label>
                </div>

                <div className="grid grid-cols-4 gap-3">
                  <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                    <span>Protocol</span>
                    <select
                      value={protocol}
                      onChange={(e) => setProtocol(e.target.value)}
                      className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-2 text-xs text-[#E6EDF6]"
                    >
                      <option>TLS</option>
                      <option>TCP</option>
                      <option>UDP</option>
                      <option>HTTP</option>
                      <option>DNS</option>
                      <option>ICMP</option>
                      <option>OTHER</option>
                    </select>
                  </label>
                  <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                    <span>Src port</span>
                    <input
                      type="number"
                      min={0}
                      max={65535}
                      disabled={protocol === 'ICMP'}
                      value={srcPort}
                      onChange={(e) => setSrcPort(e.target.value)}
                      className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-2.5 text-xs font-mono text-[#E6EDF6] disabled:opacity-40"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                    <span>Dst port</span>
                    <input
                      type="number"
                      min={0}
                      max={65535}
                      disabled={protocol === 'ICMP'}
                      value={dstPort}
                      onChange={(e) => setDstPort(e.target.value)}
                      className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-2.5 text-xs font-mono text-[#E6EDF6] disabled:opacity-40"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                    <span>Bytes</span>
                    <input
                      type="number"
                      min={1}
                      max={262144}
                      required
                      value={size}
                      onChange={(e) => setSize(e.target.value)}
                      className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-2.5 text-xs font-mono text-[#E6EDF6]"
                    />
                  </label>
                </div>
              </>
            ) : (
              <label className="flex flex-col gap-1 text-xs text-[#9CB0C9]">
                <span>Tab-separated TShark fields (epoch, src4, src6, dst4, dst6, tcp.s, udp.s, tcp.d, udp.d, len, protos)</span>
                <textarea
                  rows={4}
                  value={tsharkText}
                  onChange={(e) => setTsharkText(e.target.value)}
                  className="rounded-lg bg-[#0B111E] border border-[#233248] p-3 text-xs font-mono text-[#E6EDF6]"
                />
              </label>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="h-9 px-4 rounded-lg bg-[#2DD4BF] hover:bg-[#5EEAD4] disabled:opacity-60 text-[#082420] text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
              {submitting ? 'Sending…' : 'Send to /api/ingest'}
            </button>
          </form>
        </article>

        <article className="lg:col-span-6 bg-[#111A2B] border border-[#233248] rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between gap-3 mb-2">
              <h2 className="text-base font-semibold text-[#E6EDF6]">Cross-network REST API</h2>
              <button
                type="button"
                onClick={() => copySnippet('curl', curlJsonExample)}
                className="text-xs font-medium text-[#2DD4BF] hover:text-[#7FF2E2] inline-flex items-center gap-1"
              >
                {copiedKey === 'curl' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedKey === 'curl' ? 'Copied' : 'Copy cURL'}
              </button>
            </div>
            <p className="text-xs text-[#9CB0C9] mb-3">
              Accepts IPv4, IPv6, LAN, cloud VPC, and external collector traffic via CORS-enabled HTTPS/HTTP endpoints:
              <span className="font-mono text-[#D6E1EE] block mt-1">{origin}/api/ingest</span>
            </p>
            <pre className="p-3 rounded-lg bg-[#0B111E] border border-[#233248] text-[11px] font-mono text-[#7FF2E2] overflow-x-auto leading-relaxed">
              {curlJsonExample}
            </pre>
          </div>

          <div className="pt-3 border-t border-[#233248] text-xs text-[#9CB0C9] grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono">
            <div>GET /health</div>
            <div>GET /api/state?ip=10.0.0.0/8</div>
            <div>POST /api/ingest</div>
            <div>POST /api/ingest/tshark</div>
            <div>GET /api/networks</div>
            <div>GET /api/stream (SSE)</div>
          </div>
        </article>
      </div>

      {/* Authorized Live Capture & Downloadable Collector Scripts */}
      <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF6]">Remote host capture &amp; Python collectors</h2>
            <p className="text-xs text-[#9CB0C9] mt-0.5">
              Download pre-configured scripts pointed at <span className="font-mono text-[#D6E1EE]">{origin}</span> to stream authorized TShark metadata from any machine.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <a
              href="/api/scripts/client.py"
              download="client.py"
              className="h-9 px-3 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-medium text-[#E6EDF6] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              client.py
            </a>
            <a
              href="/api/scripts/live_capture.py"
              download="live_capture.py"
              className="h-9 px-3 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-medium text-[#E6EDF6] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              live_capture.py
            </a>
            <a
              href="/api/scripts/demo_simulator.py"
              download="demo_simulator.py"
              className="h-9 px-3 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-medium text-[#E6EDF6] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              demo_simulator.py
            </a>
          </div>
        </div>

        <ol className="list-decimal list-inside space-y-1 text-xs text-[#9CB0C9]">
          <li>Download <code className="text-[#D6E1EE]">client.py</code> and <code className="text-[#D6E1EE]">live_capture.py</code> into the same directory on your authorized host.</li>
          <li>Run <code className="text-[#D6E1EE]">tshark -D</code> to list local network interfaces.</li>
          <li>Stream metadata (no packet payloads or credentials leave your machine):</li>
        </ol>

        <div className="flex items-center justify-between gap-3 p-3 rounded-lg bg-[#0B111E] border border-[#233248]">
          <code className="text-xs font-mono text-[#7FF2E2] overflow-x-auto whitespace-nowrap">{tsharkCommand}</code>
          <button
            type="button"
            onClick={() => copySnippet('tshark', tsharkCommand)}
            className="text-xs font-medium text-[#9CB0C9] hover:text-[#E6EDF6] inline-flex items-center gap-1 shrink-0"
          >
            {copiedKey === 'tshark' ? <Check className="w-3.5 h-3.5 text-[#2DD4BF]" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedKey === 'tshark' ? 'Copied' : 'Copy'}
          </button>
        </div>
      </article>
    </div>
  );
}

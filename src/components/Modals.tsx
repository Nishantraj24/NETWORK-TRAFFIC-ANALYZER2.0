import { X } from 'lucide-react';
import type { AlertItem, PacketItem } from '../types';

interface DemoDialogProps {
  open: boolean;
  busy: boolean;
  onClose: () => void;
  onRunScenario: (scenario: string) => void;
  onReset: (scope: 'demo' | 'all') => void;
}

const SCENARIO_CARDS = [
  { id: 'baseline', title: 'Normal baseline', desc: '60 varied benign IPv4 & IPv6 records' },
  { id: 'spike', title: 'Traffic spike', desc: '42 packets from one source within window' },
  { id: 'scan', title: 'Port sweep pattern', desc: '16 distinct destination ports targeted' },
  { id: 'watched', title: 'Watched port', desc: '1 test-port record on port 23' },
];

export function DemoDialog({ open, busy, onClose, onRunScenario, onReset }: DemoDialogProps) {
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="demo-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg bg-[#111A2B] border border-[#233248] rounded-2xl p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 mb-5">
          <div>
            <h2 id="demo-dialog-title" className="text-lg font-semibold text-[#E6EDF6]">
              Run a safe simulation
            </h2>
            <p className="text-xs text-[#9CB0C9] mt-1">
              Inject bounded fictional packet metadata using reserved RFC 5737 / RFC 3849 addresses.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close simulation dialog"
            className="p-1.5 rounded-lg text-[#9CB0C9] hover:text-[#E6EDF6] hover:bg-[#19263D]"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {SCENARIO_CARDS.map((card) => (
            <button
              key={card.id}
              type="button"
              disabled={busy}
              onClick={() => onRunScenario(card.id)}
              className="p-3.5 rounded-xl bg-[#0B111E] border border-[#233248] hover:border-[#2DD4BF] hover:bg-[#16273B] text-left transition-colors disabled:opacity-50"
            >
              <div className="text-sm font-semibold text-[#E6EDF6]">{card.title}</div>
              <div className="text-xs text-[#9CB0C9] mt-1">{card.desc}</div>
            </button>
          ))}

          <button
            type="button"
            disabled={busy}
            onClick={() => onRunScenario('all')}
            className="sm:col-span-2 p-3.5 rounded-xl bg-[#163838] border border-[#29635F] hover:bg-[#1D4746] text-left transition-colors disabled:opacity-50"
          >
            <div className="text-sm font-semibold text-[#7FF2E2]">Complete walkthrough</div>
            <div className="text-xs text-[#B6F7EE] mt-1">Run all four scenarios in sequence</div>
          </button>
        </div>

        <div className="mt-5 pt-4 border-t border-[#233248] flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs text-[#8FA2B8]">Demo traffic is tagged separately from live API data.</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => onReset('demo')}
              className="px-3 py-1.5 rounded-lg bg-[#352432] border border-[#6A394D] hover:bg-[#462E41] text-xs font-semibold text-[#FCA5A5] whitespace-nowrap"
            >
              Reset demo data
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => onReset('all')}
              className="px-3 py-1.5 rounded-lg border border-[#233248] hover:bg-[#19263D] text-xs font-medium text-[#9CB0C9] whitespace-nowrap"
            >
              Clear all
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

interface AlertDetailDialogProps {
  alert: AlertItem | null;
  onClose: () => void;
  onFilterIp: (ip: string) => void;
}

export function AlertDetailDialog({ alert, onClose, onFilterIp }: AlertDetailDialogProps) {
  if (!alert) return null;

  const rows: Array<[string, string]> = [
    ['Rule', alert.rule],
    ['Alert ID', String(alert.id)],
    ['Packet ID', String(alert.packet_id)],
    ['Timestamp', new Date(alert.timestamp).toLocaleString()],
    ['Network', alert.network],
    ['Data source', alert.source === 'demo' ? 'Synthetic demo' : 'Live / API ingest'],
    ['Source IP', alert.src_ip],
    ['Destination IP', alert.dst_ip],
    ['Destination port', alert.dst_port !== null ? String(alert.dst_port) : '—'],
  ];

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="alert-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg max-h-[90vh] overflow-y-auto bg-[#111A2B] border border-[#233248] rounded-2xl p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 mb-4">
          <div>
            <div
              className={`text-xs font-semibold ${
                alert.severity === 'High' ? 'text-[#FCA5A5]' : 'text-[#FCD34D]'
              }`}
            >
              {alert.severity} severity · {alert.rule}
            </div>
            <h2 id="alert-dialog-title" className="text-lg font-semibold text-[#E6EDF6] mt-0.5">
              {alert.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close alert details"
            className="p-1.5 rounded-lg text-[#9CB0C9] hover:text-[#E6EDF6] hover:bg-[#19263D]"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="divide-y divide-[#233248] text-xs">
          {rows.map(([label, val]) => (
            <div key={label} className="py-2.5 flex items-center justify-between gap-4">
              <span className="text-[#9CB0C9]">{label}</span>
              <span className="font-mono text-[#E6EDF6] text-right break-all">{val}</span>
            </div>
          ))}
        </div>

        <div className="mt-4 space-y-3">
          <div className="p-3.5 rounded-xl bg-[#0B111E] border border-[#233248]">
            <div className="text-xs font-semibold text-[#E6EDF6]">Observed evidence</div>
            <p className="text-xs text-[#9CB0C9] mt-1 leading-relaxed">{alert.evidence}</p>
          </div>
          <div className="p-3.5 rounded-xl bg-[#0B111E] border border-[#233248]">
            <div className="text-xs font-semibold text-[#E6EDF6]">Recommended triage</div>
            <p className="text-xs text-[#9CB0C9] mt-1 leading-relaxed">{alert.guidance}</p>
          </div>
          <div className="p-3.5 rounded-xl bg-[#0B111E] border border-[#233248]">
            <div className="text-xs font-semibold text-[#E6EDF6]">Interpretation</div>
            <p className="text-xs text-[#9CB0C9] mt-1 leading-relaxed">
              A heuristic alert is a lead for investigation, not proof of malicious activity.
            </p>
          </div>
        </div>

        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            onClick={() => {
              onFilterIp(alert.src_ip);
              onClose();
            }}
            className="px-4 py-2 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-semibold text-[#E6EDF6]"
          >
            Filter packets from {alert.src_ip}
          </button>
        </div>
      </div>
    </div>
  );
}

interface PacketDetailDialogProps {
  packet: PacketItem | null;
  onClose: () => void;
  onFilterIp: (ip: string) => void;
}

export function PacketDetailDialog({ packet, onClose, onFilterIp }: PacketDetailDialogProps) {
  if (!packet) return null;

  const rows: Array<[string, string]> = [
    ['Packet ID', String(packet.id)],
    ['Timestamp', new Date(packet.timestamp).toLocaleString()],
    ['Source type', packet.source === 'demo' ? 'Synthetic demo' : 'Live / API ingest'],
    ['Network', packet.network],
    ['Sensor', packet.sensor],
    ['Source IP', packet.src_ip],
    ['Destination IP', packet.dst_ip],
    ['Protocol', packet.protocol],
    ['Source port', packet.src_port !== null ? String(packet.src_port) : '—'],
    ['Destination port', packet.dst_port !== null ? String(packet.dst_port) : '—'],
    ['Frame size', `${packet.size.toLocaleString()} bytes`],
  ];

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="packet-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md bg-[#111A2B] border border-[#233248] rounded-2xl p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 mb-4">
          <div>
            <div className="text-xs font-mono text-[#7FF2E2]">{packet.protocol} metadata</div>
            <h2 id="packet-dialog-title" className="text-lg font-semibold text-[#E6EDF6] mt-0.5">
              Packet #{packet.id}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close packet details"
            className="p-1.5 rounded-lg text-[#9CB0C9] hover:text-[#E6EDF6] hover:bg-[#19263D]"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="divide-y divide-[#233248] text-xs">
          {rows.map(([label, val]) => (
            <div key={label} className="py-2 flex items-center justify-between gap-4">
              <span className="text-[#9CB0C9]">{label}</span>
              <span className="font-mono text-[#E6EDF6] text-right break-all">{val}</span>
            </div>
          ))}
        </div>

        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            onClick={() => {
              onFilterIp(packet.src_ip);
              onClose();
            }}
            className="px-4 py-2 rounded-lg bg-[#19263D] hover:bg-[#233451] border border-[#2D405D] text-xs font-semibold text-[#E6EDF6]"
          >
            Filter by source IP
          </button>
        </div>
      </div>
    </div>
  );
}

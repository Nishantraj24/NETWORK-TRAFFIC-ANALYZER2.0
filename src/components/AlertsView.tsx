import { useEffect, useState } from 'react';
import { ArrowRight, Save } from 'lucide-react';
import { updateRulePolicy } from '../api';
import type { AlertItem, AnalyzerState } from '../types';

interface AlertsViewProps {
  data: AnalyzerState | null;
  onInspectAlert: (alert: AlertItem) => void;
  onRulesUpdated: (message: string, isError?: boolean) => void;
}

export function AlertsView({ data, onInspectAlert, onRulesUpdated }: AlertsViewProps) {
  const [severityFilter, setSeverityFilter] = useState('');
  const [ruleFilter, setRuleFilter] = useState('');

  const rules = data?.rules;
  const retention = data?.retention ?? 20000;

  const [rateThreshold, setRateThreshold] = useState(String(rules?.rate ?? 30));
  const [scanThreshold, setScanThreshold] = useState(String(rules?.scan ?? 12));
  const [windowSeconds, setWindowSeconds] = useState(String(rules?.window ?? 10));
  const [cooldownSeconds, setCooldownSeconds] = useState(String(rules?.cooldown ?? 20));
  const [eventLimit, setEventLimit] = useState(String(retention));
  const [watchedPorts, setWatchedPorts] = useState((rules?.watched_ports ?? [23, 31337]).join(', '));
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (rules) {
      setRateThreshold(String(rules.rate));
      setScanThreshold(String(rules.scan));
      setWindowSeconds(String(rules.window));
      setCooldownSeconds(String(rules.cooldown));
      setWatchedPorts(rules.watched_ports.join(', '));
    }
    if (data?.retention) {
      setEventLimit(String(data.retention));
    }
  }, [rules, data?.retention]);

  const filteredAlerts = (data?.alerts ?? []).filter((a) => {
    if (severityFilter && a.severity !== severityFilter) return false;
    if (ruleFilter && a.rule !== ruleFilter) return false;
    return true;
  });

  const handleSaveRules = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const ports = watchedPorts
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean)
        .map((p) => Number(p));

      await updateRulePolicy({
        rate_threshold: Number(rateThreshold),
        scan_threshold: Number(scanThreshold),
        window: Number(windowSeconds),
        cooldown: Number(cooldownSeconds),
        event_limit: Number(eventLimit),
        watched_ports: ports,
      });
      onRulesUpdated('Detection policy updated and persisted.');
    } catch (err) {
      onRulesUpdated(err instanceof Error ? err.message : 'Failed to update detection policy', true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-5">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF6]">Alert queue</h2>
            <p className="text-xs text-[#9CB0C9] mt-0.5">
              Heuristic findings are investigative leads, not proof of compromise. Click any alert for evidence and triage steps.
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <select
              aria-label="Filter by rule"
              value={ruleFilter}
              onChange={(e) => setRuleFilter(e.target.value)}
              className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-xs text-[#E6EDF6] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
            >
              <option value="">All rules</option>
              <option value="RATE">RATE · Traffic spike</option>
              <option value="SCAN">SCAN · Port sweep</option>
              <option value="WATCH">WATCH · Watched port</option>
            </select>

            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="h-9 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-xs text-[#E6EDF6] focus-visible:outline-2 focus-visible:outline-[#2DD4BF]"
            >
              <option value="">All severities</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
            </select>
          </div>
        </div>

        {filteredAlerts.length === 0 ? (
          <div className="py-12 border border-dashed border-[#233248] rounded-lg text-center text-sm text-[#9CB0C9]">
            No matching alerts detected.
          </div>
        ) : (
          <div className="divide-y divide-[#233248]">
            {filteredAlerts.map((alert) => (
              <button
                key={alert.id}
                type="button"
                onClick={() => onInspectAlert(alert)}
                className="w-full py-3.5 px-3 -mx-3 rounded-lg hover:bg-[#172338] flex items-center justify-between gap-4 text-left transition-colors"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-[#E6EDF6]">
                    <span
                      className={`text-xs font-semibold ${
                        alert.severity === 'High' ? 'text-[#FCA5A5]' : 'text-[#FCD34D]'
                      }`}
                    >
                      {alert.severity}
                    </span>
                    <span className="text-[#4F627A]" aria-hidden="true">·</span>
                    <span className="font-mono text-xs text-[#7FF2E2]">{alert.rule}</span>
                    <span className="text-[#4F627A]" aria-hidden="true">·</span>
                    <span>{alert.title}</span>
                  </div>
                  <div className="mt-1 text-xs font-mono text-[#9CB0C9] truncate">
                    {alert.src_ip} → {alert.dst_ip}
                    {alert.dst_port !== null ? `:${alert.dst_port}` : ''} · {alert.network} ·{' '}
                    {alert.source === 'demo' ? 'Synthetic demo' : 'Live / API'} · {alert.evidence}
                  </div>
                </div>
                <ArrowRight className="w-4 h-4 text-[#7F93AC] shrink-0" />
              </button>
            ))}
          </div>
        )}
      </article>

      {/* Live Detection Policy Editor */}
      <article className="bg-[#111A2B] border border-[#233248] rounded-xl p-5">
        <div className="mb-4">
          <h2 className="text-base font-semibold text-[#E6EDF6]">Detection policy</h2>
          <p className="text-xs text-[#9CB0C9] mt-0.5">
            Tune rolling-window thresholds and watched destination ports across all incoming networks.
          </p>
        </div>

        <form onSubmit={handleSaveRules} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          <label className="flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
            <span>Traffic spike threshold (packets)</span>
            <input
              type="number"
              min={2}
              max={1000}
              value={rateThreshold}
              onChange={(e) => setRateThreshold(e.target.value)}
              className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono tabular-nums text-[#E6EDF6]"
            />
          </label>

          <label className="flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
            <span>Port sweep threshold (distinct ports)</span>
            <input
              type="number"
              min={2}
              max={1000}
              value={scanThreshold}
              onChange={(e) => setScanThreshold(e.target.value)}
              className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono tabular-nums text-[#E6EDF6]"
            />
          </label>

          <label className="flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
            <span>Rolling window (seconds)</span>
            <input
              type="number"
              min={1}
              max={120}
              value={windowSeconds}
              onChange={(e) => setWindowSeconds(e.target.value)}
              className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono tabular-nums text-[#E6EDF6]"
            />
          </label>

          <label className="flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
            <span>Alert cooldown (seconds)</span>
            <input
              type="number"
              min={1}
              max={300}
              value={cooldownSeconds}
              onChange={(e) => setCooldownSeconds(e.target.value)}
              className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono tabular-nums text-[#E6EDF6]"
            />
          </label>

          <label className="flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
            <span>Retention cap (packets)</span>
            <input
              type="number"
              min={100}
              max={100000}
              value={eventLimit}
              onChange={(e) => setEventLimit(e.target.value)}
              className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono tabular-nums text-[#E6EDF6]"
            />
          </label>

          <label className="flex flex-col gap-1.5 text-xs font-medium text-[#9CB0C9]">
            <span>Watched ports (comma-separated)</span>
            <input
              type="text"
              value={watchedPorts}
              onChange={(e) => setWatchedPorts(e.target.value)}
              placeholder="23, 31337"
              className="h-10 rounded-lg bg-[#0B111E] border border-[#233248] px-3 text-sm font-mono text-[#E6EDF6]"
            />
          </label>

          <div className="sm:col-span-2 lg:col-span-3 flex justify-end pt-1">
            <button
              type="submit"
              disabled={saving}
              className="h-10 px-5 rounded-lg bg-[#2DD4BF] hover:bg-[#5EEAD4] disabled:opacity-60 text-[#082420] text-sm font-semibold inline-flex items-center gap-2 whitespace-nowrap transition-colors"
            >
              <Save className="w-4 h-4" />
              {saving ? 'Saving policy…' : 'Save detection policy'}
            </button>
          </div>
        </form>
      </article>
    </div>
  );
}

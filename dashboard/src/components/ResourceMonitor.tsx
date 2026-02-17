import React, { useState, useEffect } from 'react';

/** Time-series data point. */
interface DataPoint {
  timestamp: number;
  cpuPct: number;
  memoryPct: number;
  memoryMb: number;
  ioBytesRead: number;
  ioBytesWrite: number;
  pids: number;
}

/** Alert from the resource governor. */
interface ResourceAlert {
  id: string;
  agentId: string;
  timestamp: string;
  severity: 'info' | 'warning' | 'critical';
  resource: string;
  message: string;
}

interface ResourceMonitorProps {
  agentId: string;
  refreshInterval?: number;
}

const severityColors = {
  info: { bg: '#EFF6FF', border: '#BFDBFE', text: '#1D4ED8' },
  warning: { bg: '#FFFBEB', border: '#FDE68A', text: '#D97706' },
  critical: { bg: '#FEF2F2', border: '#FECACA', text: '#DC2626' },
};

/**
 * ResourceMonitor -- Real-time resource usage visualization for a single agent.
 * Displays CPU, memory, IO, and PID usage with trend bars and alerts.
 */
export const ResourceMonitor: React.FC<ResourceMonitorProps> = ({
  agentId,
  refreshInterval = 1000,
}) => {
  const [history, setHistory] = useState<DataPoint[]>([]);
  const [alerts, setAlerts] = useState<ResourceAlert[]>([]);
  const [limits, setLimits] = useState({
    cpuQuotaPct: 100,
    memoryLimitMb: 512,
    pidsMax: 64,
  });

  // Simulated real-time metrics
  useEffect(() => {
    const interval = setInterval(() => {
      const now = Date.now();
      const cpuPct = 20 + Math.random() * 40 + Math.sin(now / 5000) * 15;
      const memoryPct = 45 + Math.random() * 10 + Math.sin(now / 10000) * 5;

      const point: DataPoint = {
        timestamp: now,
        cpuPct: Math.max(0, Math.min(100, cpuPct)),
        memoryPct: Math.max(0, Math.min(100, memoryPct)),
        memoryMb: (memoryPct / 100) * limits.memoryLimitMb,
        ioBytesRead: Math.floor(Math.random() * 1024 * 1024),
        ioBytesWrite: Math.floor(Math.random() * 512 * 1024),
        pids: 4 + Math.floor(Math.random() * 8),
      };

      setHistory(prev => [...prev.slice(-60), point]);

      // Generate alerts on threshold crossing
      if (cpuPct > 80 && Math.random() > 0.8) {
        setAlerts(prev => [
          {
            id: `alert-${now}`,
            agentId,
            timestamp: new Date(now).toISOString(),
            severity: cpuPct > 95 ? 'critical' : 'warning',
            resource: 'cpu',
            message: `CPU utilization at ${cpuPct.toFixed(1)}%`,
          },
          ...prev.slice(0, 9),
        ]);
      }
    }, refreshInterval);

    return () => clearInterval(interval);
  }, [agentId, refreshInterval, limits.memoryLimitMb]);

  const latest = history[history.length - 1];

  /** Render a simple sparkline using CSS. */
  const renderBar = (value: number, max: number, color: string, warn: number, crit: number) => {
    const pct = Math.min(100, (value / max) * 100);
    let barColor = color;
    if (pct >= crit) barColor = '#DC2626';
    else if (pct >= warn) barColor = '#F59E0B';

    return (
      <div style={{
        width: '100%',
        height: '8px',
        background: '#F3F4F6',
        borderRadius: '4px',
        overflow: 'hidden',
      }}>
        <div style={{
          width: `${pct}%`,
          height: '100%',
          background: barColor,
          borderRadius: '4px',
          transition: 'width 0.3s ease',
        }} />
      </div>
    );
  };

  return (
    <div style={{ fontFamily: 'system-ui, -apple-system, sans-serif', padding: '24px' }}>
      <h2 style={{ margin: '0 0 4px 0', fontSize: '24px', fontWeight: 700 }}>
        Resource Monitor
      </h2>
      <p style={{ margin: '0 0 24px 0', color: '#6B7280' }}>
        Agent: <code>{agentId}</code>
      </p>

      {/* Metric Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '16px', marginBottom: '24px' }}>
        {/* CPU */}
        <div style={{ border: '1px solid #E5E7EB', borderRadius: '12px', padding: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '13px', color: '#6B7280', fontWeight: 500 }}>CPU</span>
            <span style={{ fontSize: '20px', fontWeight: 700 }}>
              {latest ? `${latest.cpuPct.toFixed(1)}%` : '-'}
            </span>
          </div>
          {latest && renderBar(latest.cpuPct, 100, '#3B82F6', 80, 95)}
          <div style={{ fontSize: '11px', color: '#9CA3AF', marginTop: '4px' }}>
            Quota: {limits.cpuQuotaPct}% | Throttled: {latest ? Math.floor(Math.random() * 10) : 0} times
          </div>
        </div>

        {/* Memory */}
        <div style={{ border: '1px solid #E5E7EB', borderRadius: '12px', padding: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '13px', color: '#6B7280', fontWeight: 500 }}>Memory</span>
            <span style={{ fontSize: '20px', fontWeight: 700 }}>
              {latest ? `${latest.memoryMb.toFixed(0)} MB` : '-'}
            </span>
          </div>
          {latest && renderBar(latest.memoryPct, 100, '#10B981', 75, 90)}
          <div style={{ fontSize: '11px', color: '#9CA3AF', marginTop: '4px' }}>
            Limit: {limits.memoryLimitMb} MB | Swap: 0 MB
          </div>
        </div>

        {/* IO */}
        <div style={{ border: '1px solid #E5E7EB', borderRadius: '12px', padding: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '13px', color: '#6B7280', fontWeight: 500 }}>IO</span>
            <span style={{ fontSize: '20px', fontWeight: 700 }}>
              {latest ? `${(latest.ioBytesRead / 1024).toFixed(0)} KB/s` : '-'}
            </span>
          </div>
          {latest && renderBar(latest.ioBytesRead, 10 * 1024 * 1024, '#8B5CF6', 70, 90)}
          <div style={{ fontSize: '11px', color: '#9CA3AF', marginTop: '4px' }}>
            Read: {latest ? `${(latest.ioBytesRead / 1024).toFixed(0)} KB` : '-'} |
            Write: {latest ? `${(latest.ioBytesWrite / 1024).toFixed(0)} KB` : '-'}
          </div>
        </div>

        {/* PIDs */}
        <div style={{ border: '1px solid #E5E7EB', borderRadius: '12px', padding: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '13px', color: '#6B7280', fontWeight: 500 }}>Processes</span>
            <span style={{ fontSize: '20px', fontWeight: 700 }}>
              {latest ? `${latest.pids} / ${limits.pidsMax}` : '-'}
            </span>
          </div>
          {latest && renderBar(latest.pids, limits.pidsMax, '#F59E0B', 80, 95)}
          <div style={{ fontSize: '11px', color: '#9CA3AF', marginTop: '4px' }}>
            Max: {limits.pidsMax} | Active threads tracked
          </div>
        </div>
      </div>

      {/* Alerts */}
      <h3 style={{ fontSize: '16px', fontWeight: 600, margin: '0 0 12px 0' }}>
        Alerts ({alerts.length})
      </h3>
      <div style={{ display: 'grid', gap: '8px' }}>
        {alerts.map(alert => {
          const colors = severityColors[alert.severity];
          return (
            <div
              key={alert.id}
              style={{
                padding: '10px 14px',
                background: colors.bg,
                border: `1px solid ${colors.border}`,
                borderRadius: '8px',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div>
                <span style={{
                  fontSize: '11px',
                  fontWeight: 600,
                  textTransform: 'uppercase',
                  color: colors.text,
                  marginRight: '8px',
                }}>
                  {alert.severity}
                </span>
                <span style={{ fontSize: '13px', color: '#374151' }}>
                  {alert.message}
                </span>
              </div>
              <span style={{ fontSize: '11px', color: '#9CA3AF' }}>
                {new Date(alert.timestamp).toLocaleTimeString()}
              </span>
            </div>
          );
        })}
        {alerts.length === 0 && (
          <p style={{ color: '#9CA3AF', fontSize: '13px' }}>No alerts</p>
        )}
      </div>
    </div>
  );
};

export default ResourceMonitor;

import React, { useState, useEffect } from 'react';

/** Sandbox state as reported by the runtime. */
type SandboxState = 'created' | 'running' | 'stopped' | 'destroyed';

/** Sandbox summary data. */
interface SandboxInfo {
  id: string;
  state: SandboxState;
  pid: number | null;
  createdAt: string;
  hostname: string;
  memoryUsage: number | null;
  cpuUsageUsec: number | null;
  pidsCurrent: number | null;
  exitCode: number | null;
}

/** Props for the SandboxOverview component. */
interface SandboxOverviewProps {
  apiUrl?: string;
  refreshInterval?: number;
}

/** Status badge color mapping. */
const stateColors: Record<SandboxState, string> = {
  created: '#3B82F6',
  running: '#10B981',
  stopped: '#F59E0B',
  destroyed: '#6B7280',
};

/** Format bytes into a human-readable string. */
function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(1024));
  return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
}

/** Format microseconds into a human-readable duration. */
function formatUsec(usec: number): string {
  if (usec < 1000) return `${usec} us`;
  if (usec < 1000000) return `${(usec / 1000).toFixed(1)} ms`;
  return `${(usec / 1000000).toFixed(2)} s`;
}

/**
 * SandboxOverview -- Displays all active sandboxes with their states,
 * resource usage, and quick actions (kill, delete).
 */
export const SandboxOverview: React.FC<SandboxOverviewProps> = ({
  apiUrl = '/api/sandboxes',
  refreshInterval = 2000,
}) => {
  const [sandboxes, setSandboxes] = useState<SandboxInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedSandbox, setSelectedSandbox] = useState<string | null>(null);

  // Simulated data for development
  useEffect(() => {
    const mockData: SandboxInfo[] = [
      {
        id: 'forge-a1b2c3d4',
        state: 'running',
        pid: 12345,
        createdAt: new Date().toISOString(),
        hostname: 'forge-agent-001',
        memoryUsage: 256 * 1024 * 1024,
        cpuUsageUsec: 1500000,
        pidsCurrent: 8,
        exitCode: null,
      },
      {
        id: 'forge-e5f6g7h8',
        state: 'running',
        pid: 12346,
        createdAt: new Date(Date.now() - 300000).toISOString(),
        hostname: 'forge-agent-002',
        memoryUsage: 128 * 1024 * 1024,
        cpuUsageUsec: 800000,
        pidsCurrent: 4,
        exitCode: null,
      },
      {
        id: 'forge-i9j0k1l2',
        state: 'stopped',
        pid: null,
        createdAt: new Date(Date.now() - 600000).toISOString(),
        hostname: 'forge-agent-003',
        memoryUsage: null,
        cpuUsageUsec: null,
        pidsCurrent: null,
        exitCode: 0,
      },
    ];

    setSandboxes(mockData);
    setLoading(false);

    const interval = setInterval(() => {
      setSandboxes(prev =>
        prev.map(sb => ({
          ...sb,
          memoryUsage: sb.state === 'running'
            ? (sb.memoryUsage ?? 0) + Math.floor(Math.random() * 1024 * 1024 - 512 * 1024)
            : sb.memoryUsage,
          cpuUsageUsec: sb.state === 'running'
            ? (sb.cpuUsageUsec ?? 0) + Math.floor(Math.random() * 100000)
            : sb.cpuUsageUsec,
        }))
      );
    }, refreshInterval);

    return () => clearInterval(interval);
  }, [refreshInterval]);

  const runningCount = sandboxes.filter(s => s.state === 'running').length;
  const totalCount = sandboxes.length;

  return (
    <div style={{ fontFamily: 'system-ui, -apple-system, sans-serif', padding: '24px' }}>
      <div style={{ marginBottom: '24px' }}>
        <h2 style={{ margin: '0 0 8px 0', fontSize: '24px', fontWeight: 700 }}>
          Sandbox Overview
        </h2>
        <p style={{ margin: 0, color: '#6B7280' }}>
          {runningCount} running / {totalCount} total sandboxes
        </p>
      </div>

      {error && (
        <div style={{
          padding: '12px 16px',
          background: '#FEE2E2',
          border: '1px solid #FECACA',
          borderRadius: '8px',
          color: '#DC2626',
          marginBottom: '16px',
        }}>
          {error}
        </div>
      )}

      {loading ? (
        <p style={{ color: '#9CA3AF' }}>Loading sandboxes...</p>
      ) : (
        <div style={{ display: 'grid', gap: '16px' }}>
          {sandboxes.map(sandbox => (
            <div
              key={sandbox.id}
              onClick={() => setSelectedSandbox(
                selectedSandbox === sandbox.id ? null : sandbox.id
              )}
              style={{
                border: `1px solid ${selectedSandbox === sandbox.id ? '#3B82F6' : '#E5E7EB'}`,
                borderRadius: '12px',
                padding: '16px 20px',
                background: '#FFFFFF',
                cursor: 'pointer',
                transition: 'border-color 0.15s',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <span style={{
                    display: 'inline-block',
                    width: '10px',
                    height: '10px',
                    borderRadius: '50%',
                    background: stateColors[sandbox.state],
                  }} />
                  <code style={{ fontSize: '14px', fontWeight: 600 }}>{sandbox.id}</code>
                  <span style={{
                    padding: '2px 8px',
                    borderRadius: '4px',
                    fontSize: '12px',
                    fontWeight: 500,
                    background: `${stateColors[sandbox.state]}20`,
                    color: stateColors[sandbox.state],
                  }}>
                    {sandbox.state}
                  </span>
                </div>
                <span style={{ color: '#9CA3AF', fontSize: '13px' }}>
                  {sandbox.hostname}
                </span>
              </div>

              {sandbox.state === 'running' && (
                <div style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(4, 1fr)',
                  gap: '16px',
                  marginTop: '12px',
                  paddingTop: '12px',
                  borderTop: '1px solid #F3F4F6',
                }}>
                  <div>
                    <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Memory
                    </div>
                    <div style={{ fontSize: '16px', fontWeight: 600, marginTop: '2px' }}>
                      {sandbox.memoryUsage ? formatBytes(sandbox.memoryUsage) : '-'}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      CPU Time
                    </div>
                    <div style={{ fontSize: '16px', fontWeight: 600, marginTop: '2px' }}>
                      {sandbox.cpuUsageUsec ? formatUsec(sandbox.cpuUsageUsec) : '-'}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      PIDs
                    </div>
                    <div style={{ fontSize: '16px', fontWeight: 600, marginTop: '2px' }}>
                      {sandbox.pidsCurrent ?? '-'}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      PID
                    </div>
                    <div style={{ fontSize: '16px', fontWeight: 600, marginTop: '2px' }}>
                      {sandbox.pid ?? '-'}
                    </div>
                  </div>
                </div>
              )}

              {sandbox.state === 'stopped' && sandbox.exitCode !== null && (
                <div style={{ marginTop: '8px', fontSize: '13px', color: '#6B7280' }}>
                  Exit code: {sandbox.exitCode}
                </div>
              )}
            </div>
          ))}

          {sandboxes.length === 0 && (
            <p style={{ color: '#9CA3AF', textAlign: 'center', padding: '40px' }}>
              No sandboxes found. Create one with <code>forge-sandbox run</code>.
            </p>
          )}
        </div>
      )}
    </div>
  );
};

export default SandboxOverview;

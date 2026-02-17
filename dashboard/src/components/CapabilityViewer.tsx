import React, { useState, useEffect } from 'react';

/** Operation type for capability tokens. */
type Operation = 'read' | 'write' | 'create' | 'delete' | 'list' | 'execute' | 'stat';

/** A single capability token. */
interface CapabilityToken {
  id: string;
  agentId: string;
  pathPattern: string;
  operations: Operation[];
  issuedAt: string;
  expiresAt: string;
  maxUses: number | null;
  useCount: number;
  revoked: boolean;
}

/** Audit log entry from the policy engine. */
interface AuditEntry {
  timestamp: string;
  agentId: string;
  action: 'grant' | 'deny' | 'revoke' | 'expired' | 'use';
  path: string;
  operation: Operation;
  tokenId: string | null;
  reason: string;
}

interface CapabilityViewerProps {
  agentId?: string;
  apiUrl?: string;
}

const opColors: Record<Operation, string> = {
  read: '#3B82F6',
  write: '#F59E0B',
  create: '#10B981',
  delete: '#EF4444',
  list: '#8B5CF6',
  execute: '#EC4899',
  stat: '#6B7280',
};

/**
 * CapabilityViewer -- Displays capability tokens, their status, and audit log
 * for the FORGE capability-based filesystem.
 */
export const CapabilityViewer: React.FC<CapabilityViewerProps> = ({
  agentId,
}) => {
  const [tokens, setTokens] = useState<CapabilityToken[]>([]);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);
  const [filter, setFilter] = useState<'all' | 'active' | 'expired' | 'revoked'>('all');
  const [selectedToken, setSelectedToken] = useState<string | null>(null);

  // Simulated token data
  useEffect(() => {
    const now = new Date();
    const mockTokens: CapabilityToken[] = [
      {
        id: 'cap-001',
        agentId: agentId ?? 'forge-agent-001',
        pathPattern: '/workspace/**',
        operations: ['read', 'write', 'create', 'list', 'stat'],
        issuedAt: new Date(now.getTime() - 3600000).toISOString(),
        expiresAt: new Date(now.getTime() + 3600000).toISOString(),
        maxUses: null,
        useCount: 142,
        revoked: false,
      },
      {
        id: 'cap-002',
        agentId: agentId ?? 'forge-agent-001',
        pathPattern: '/tmp/*',
        operations: ['read', 'write', 'create', 'delete', 'list', 'stat'],
        issuedAt: new Date(now.getTime() - 7200000).toISOString(),
        expiresAt: new Date(now.getTime() + 7200000).toISOString(),
        maxUses: 500,
        useCount: 87,
        revoked: false,
      },
      {
        id: 'cap-003',
        agentId: agentId ?? 'forge-agent-001',
        pathPattern: '/models/*.bin',
        operations: ['read', 'stat'],
        issuedAt: new Date(now.getTime() - 1800000).toISOString(),
        expiresAt: new Date(now.getTime() + 5400000).toISOString(),
        maxUses: 10,
        useCount: 3,
        revoked: false,
      },
      {
        id: 'cap-004',
        agentId: agentId ?? 'forge-agent-001',
        pathPattern: '/config/*.yaml',
        operations: ['read'],
        issuedAt: new Date(now.getTime() - 86400000).toISOString(),
        expiresAt: new Date(now.getTime() - 3600000).toISOString(),
        maxUses: null,
        useCount: 24,
        revoked: false,
      },
      {
        id: 'cap-005',
        agentId: agentId ?? 'forge-agent-001',
        pathPattern: '/secrets/**',
        operations: ['read', 'write'],
        issuedAt: new Date(now.getTime() - 600000).toISOString(),
        expiresAt: new Date(now.getTime() + 600000).toISOString(),
        maxUses: null,
        useCount: 2,
        revoked: true,
      },
    ];

    const mockAudit: AuditEntry[] = [
      {
        timestamp: new Date(now.getTime() - 30000).toISOString(),
        agentId: agentId ?? 'forge-agent-001',
        action: 'use',
        path: '/workspace/src/main.rs',
        operation: 'read',
        tokenId: 'cap-001',
        reason: 'Access granted via capability token',
      },
      {
        timestamp: new Date(now.getTime() - 60000).toISOString(),
        agentId: agentId ?? 'forge-agent-001',
        action: 'deny',
        path: '/etc/shadow',
        operation: 'read',
        tokenId: null,
        reason: 'Path matches global deny pattern',
      },
      {
        timestamp: new Date(now.getTime() - 120000).toISOString(),
        agentId: agentId ?? 'forge-agent-001',
        action: 'use',
        path: '/tmp/output.json',
        operation: 'write',
        tokenId: 'cap-002',
        reason: 'Access granted via capability token',
      },
      {
        timestamp: new Date(now.getTime() - 180000).toISOString(),
        agentId: agentId ?? 'forge-agent-001',
        action: 'revoke',
        path: '/secrets/**',
        operation: 'read',
        tokenId: 'cap-005',
        reason: 'Token revoked by policy engine: suspicious access pattern',
      },
      {
        timestamp: new Date(now.getTime() - 240000).toISOString(),
        agentId: agentId ?? 'forge-agent-001',
        action: 'grant',
        path: '/workspace/**',
        operation: 'read',
        tokenId: 'cap-001',
        reason: 'Token issued for workspace access',
      },
      {
        timestamp: new Date(now.getTime() - 300000).toISOString(),
        agentId: agentId ?? 'forge-agent-001',
        action: 'deny',
        path: '/proc/1/mem',
        operation: 'read',
        tokenId: null,
        reason: 'Path matches global deny pattern: /proc/*/mem',
      },
    ];

    setTokens(mockTokens);
    setAuditLog(mockAudit);
  }, [agentId]);

  const isExpired = (token: CapabilityToken) =>
    new Date(token.expiresAt) < new Date();

  const isExhausted = (token: CapabilityToken) =>
    token.maxUses !== null && token.useCount >= token.maxUses;

  const getTokenStatus = (token: CapabilityToken): string => {
    if (token.revoked) return 'revoked';
    if (isExpired(token)) return 'expired';
    if (isExhausted(token)) return 'exhausted';
    return 'active';
  };

  const statusColors: Record<string, { bg: string; text: string; border: string }> = {
    active: { bg: '#ECFDF5', text: '#059669', border: '#A7F3D0' },
    expired: { bg: '#FEF3C7', text: '#D97706', border: '#FDE68A' },
    revoked: { bg: '#FEE2E2', text: '#DC2626', border: '#FECACA' },
    exhausted: { bg: '#F3F4F6', text: '#6B7280', border: '#D1D5DB' },
  };

  const auditActionColors: Record<string, string> = {
    grant: '#059669',
    deny: '#DC2626',
    revoke: '#D97706',
    expired: '#6B7280',
    use: '#3B82F6',
  };

  const filteredTokens = tokens.filter(t => {
    if (filter === 'all') return true;
    return getTokenStatus(t) === filter;
  });

  const timeRemaining = (expiresAt: string): string => {
    const diff = new Date(expiresAt).getTime() - Date.now();
    if (diff <= 0) return 'Expired';
    const mins = Math.floor(diff / 60000);
    if (mins < 60) return `${mins}m remaining`;
    const hours = Math.floor(mins / 60);
    return `${hours}h ${mins % 60}m remaining`;
  };

  return (
    <div style={{ fontFamily: 'system-ui, -apple-system, sans-serif', padding: '24px' }}>
      <h2 style={{ margin: '0 0 4px 0', fontSize: '24px', fontWeight: 700 }}>
        Capability Tokens
      </h2>
      <p style={{ margin: '0 0 20px 0', color: '#6B7280' }}>
        HMAC-SHA256 signed filesystem access tokens
      </p>

      {/* Filter tabs */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '20px' }}>
        {(['all', 'active', 'expired', 'revoked'] as const).map(f => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            style={{
              padding: '6px 14px',
              borderRadius: '6px',
              border: 'none',
              background: filter === f ? '#1F2937' : '#F3F4F6',
              color: filter === f ? '#FFFFFF' : '#6B7280',
              fontSize: '13px',
              fontWeight: 500,
              cursor: 'pointer',
              textTransform: 'capitalize',
            }}
          >
            {f} ({f === 'all' ? tokens.length : tokens.filter(t => getTokenStatus(t) === f).length})
          </button>
        ))}
      </div>

      {/* Token list */}
      <div style={{ display: 'grid', gap: '12px', marginBottom: '32px' }}>
        {filteredTokens.map(token => {
          const status = getTokenStatus(token);
          const colors = statusColors[status];
          const isSelected = selectedToken === token.id;

          return (
            <div
              key={token.id}
              onClick={() => setSelectedToken(isSelected ? null : token.id)}
              style={{
                border: `1px solid ${isSelected ? '#3B82F6' : '#E5E7EB'}`,
                borderRadius: '12px',
                padding: '16px',
                cursor: 'pointer',
                transition: 'border-color 0.15s',
              }}
            >
              {/* Token header */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
                    <code style={{ fontSize: '13px', fontWeight: 600 }}>{token.id}</code>
                    <span style={{
                      padding: '2px 8px',
                      borderRadius: '4px',
                      fontSize: '11px',
                      fontWeight: 600,
                      textTransform: 'uppercase',
                      background: colors.bg,
                      color: colors.text,
                      border: `1px solid ${colors.border}`,
                    }}>
                      {status}
                    </span>
                  </div>
                  <div style={{ fontSize: '15px', fontWeight: 500 }}>
                    <code style={{ background: '#F3F4F6', padding: '2px 6px', borderRadius: '4px' }}>
                      {token.pathPattern}
                    </code>
                  </div>
                </div>
                <div style={{ textAlign: 'right', fontSize: '12px', color: '#9CA3AF' }}>
                  {status === 'active' && timeRemaining(token.expiresAt)}
                  {status === 'expired' && 'Expired'}
                  {status === 'revoked' && 'Revoked'}
                  {status === 'exhausted' && 'Uses exhausted'}
                </div>
              </div>

              {/* Operations */}
              <div style={{ display: 'flex', gap: '4px', marginTop: '10px', flexWrap: 'wrap' }}>
                {token.operations.map(op => (
                  <span
                    key={op}
                    style={{
                      padding: '2px 8px',
                      borderRadius: '4px',
                      fontSize: '11px',
                      fontWeight: 500,
                      background: `${opColors[op]}18`,
                      color: opColors[op],
                    }}
                  >
                    {op}
                  </span>
                ))}
              </div>

              {/* Expanded details */}
              {isSelected && (
                <div style={{
                  marginTop: '14px',
                  paddingTop: '14px',
                  borderTop: '1px solid #F3F4F6',
                  display: 'grid',
                  gridTemplateColumns: 'repeat(3, 1fr)',
                  gap: '12px',
                }}>
                  <div>
                    <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Issued
                    </div>
                    <div style={{ fontSize: '13px', marginTop: '2px' }}>
                      {new Date(token.issuedAt).toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Expires
                    </div>
                    <div style={{ fontSize: '13px', marginTop: '2px' }}>
                      {new Date(token.expiresAt).toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Usage
                    </div>
                    <div style={{ fontSize: '13px', marginTop: '2px' }}>
                      {token.useCount}{token.maxUses ? ` / ${token.maxUses}` : ' (unlimited)'}
                    </div>
                  </div>
                  {/* Usage bar */}
                  {token.maxUses && (
                    <div style={{ gridColumn: '1 / -1' }}>
                      <div style={{
                        width: '100%',
                        height: '6px',
                        background: '#F3F4F6',
                        borderRadius: '3px',
                        overflow: 'hidden',
                      }}>
                        <div style={{
                          width: `${Math.min(100, (token.useCount / token.maxUses) * 100)}%`,
                          height: '100%',
                          background: token.useCount / token.maxUses > 0.9 ? '#EF4444' : '#3B82F6',
                          borderRadius: '3px',
                          transition: 'width 0.3s ease',
                        }} />
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}

        {filteredTokens.length === 0 && (
          <p style={{ color: '#9CA3AF', textAlign: 'center', padding: '24px' }}>
            No tokens match the current filter.
          </p>
        )}
      </div>

      {/* Audit Log */}
      <h3 style={{ fontSize: '16px', fontWeight: 600, margin: '0 0 12px 0' }}>
        Audit Log
      </h3>
      <div style={{ display: 'grid', gap: '6px' }}>
        {auditLog.map((entry, idx) => (
          <div
            key={idx}
            style={{
              padding: '10px 14px',
              borderRadius: '8px',
              border: '1px solid #F3F4F6',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              fontSize: '13px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <span style={{
                width: '8px',
                height: '8px',
                borderRadius: '50%',
                background: auditActionColors[entry.action] ?? '#6B7280',
                display: 'inline-block',
                flexShrink: 0,
              }} />
              <span style={{
                fontWeight: 600,
                textTransform: 'uppercase',
                fontSize: '11px',
                color: auditActionColors[entry.action] ?? '#6B7280',
                width: '52px',
              }}>
                {entry.action}
              </span>
              <code style={{
                background: '#F3F4F6',
                padding: '1px 6px',
                borderRadius: '3px',
                fontSize: '12px',
              }}>
                {entry.operation}
              </code>
              <span style={{ color: '#374151' }}>{entry.path}</span>
            </div>
            <span style={{ color: '#9CA3AF', fontSize: '11px', whiteSpace: 'nowrap', marginLeft: '12px' }}>
              {new Date(entry.timestamp).toLocaleTimeString()}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};

export default CapabilityViewer;

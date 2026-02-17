import React, { useState, useEffect } from 'react';

/** Network ACL rule action. */
type RuleAction = 'allow' | 'deny';

/** HTTP method. */
type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD' | 'OPTIONS' | '*';

/** A single firewall ACL rule. */
interface AclRule {
  id: string;
  agentId: string;
  action: RuleAction;
  host: string;
  port: number | null;
  methods: HttpMethod[];
  pathPrefix: string | null;
  priority: number;
  hitCount: number;
  createdAt: string;
  expiresAt: string | null;
  description: string;
}

/** Firewall statistics. */
interface FirewallStats {
  totalPackets: number;
  allowedPackets: number;
  droppedPackets: number;
  httpInspections: number;
  activeConnections: number;
  bytesInspected: number;
}

interface NetworkRulesProps {
  agentId?: string;
}

const actionColors = {
  allow: { bg: '#ECFDF5', text: '#059669', border: '#A7F3D0' },
  deny: { bg: '#FEE2E2', text: '#DC2626', border: '#FECACA' },
};

/**
 * NetworkRules -- Displays per-agent network firewall rules, connection status,
 * and traffic statistics for the FORGE network firewall.
 */
export const NetworkRules: React.FC<NetworkRulesProps> = ({ agentId }) => {
  const [rules, setRules] = useState<AclRule[]>([]);
  const [stats, setStats] = useState<FirewallStats>({
    totalPackets: 0,
    allowedPackets: 0,
    droppedPackets: 0,
    httpInspections: 0,
    activeConnections: 0,
    bytesInspected: 0,
  });
  const [showAddRule, setShowAddRule] = useState(false);
  const [newRule, setNewRule] = useState({
    action: 'allow' as RuleAction,
    host: '',
    port: '',
    methods: '*' as string,
    pathPrefix: '',
    description: '',
  });

  const effectiveAgentId = agentId ?? 'forge-agent-001';

  // Simulated rules and stats
  useEffect(() => {
    const mockRules: AclRule[] = [
      {
        id: 'rule-001',
        agentId: effectiveAgentId,
        action: 'allow',
        host: 'api.openai.com',
        port: 443,
        methods: ['POST'],
        pathPrefix: '/v1/',
        priority: 100,
        hitCount: 2847,
        createdAt: new Date(Date.now() - 86400000).toISOString(),
        expiresAt: null,
        description: 'OpenAI API access for inference',
      },
      {
        id: 'rule-002',
        agentId: effectiveAgentId,
        action: 'allow',
        host: 'api.anthropic.com',
        port: 443,
        methods: ['POST'],
        pathPrefix: '/v1/messages',
        priority: 100,
        hitCount: 1523,
        createdAt: new Date(Date.now() - 86400000).toISOString(),
        expiresAt: null,
        description: 'Anthropic API access for Claude',
      },
      {
        id: 'rule-003',
        agentId: effectiveAgentId,
        action: 'allow',
        host: '*.huggingface.co',
        port: 443,
        methods: ['GET'],
        pathPrefix: null,
        priority: 90,
        hitCount: 312,
        createdAt: new Date(Date.now() - 3600000).toISOString(),
        expiresAt: null,
        description: 'HuggingFace model downloads',
      },
      {
        id: 'rule-004',
        agentId: effectiveAgentId,
        action: 'allow',
        host: 'pypi.org',
        port: 443,
        methods: ['GET'],
        pathPrefix: '/simple/',
        priority: 80,
        hitCount: 67,
        createdAt: new Date(Date.now() - 7200000).toISOString(),
        expiresAt: new Date(Date.now() + 3600000).toISOString(),
        description: 'PyPI package index (temporary)',
      },
      {
        id: 'rule-005',
        agentId: effectiveAgentId,
        action: 'deny',
        host: '169.254.169.254',
        port: null,
        methods: ['*'],
        pathPrefix: null,
        priority: 1000,
        hitCount: 14,
        createdAt: new Date(Date.now() - 86400000).toISOString(),
        expiresAt: null,
        description: 'Block cloud metadata endpoint (SSRF prevention)',
      },
      {
        id: 'rule-006',
        agentId: effectiveAgentId,
        action: 'deny',
        host: '*.internal',
        port: null,
        methods: ['*'],
        pathPrefix: null,
        priority: 900,
        hitCount: 3,
        createdAt: new Date(Date.now() - 86400000).toISOString(),
        expiresAt: null,
        description: 'Block internal network access',
      },
      {
        id: 'rule-007',
        agentId: effectiveAgentId,
        action: 'deny',
        host: '*',
        port: null,
        methods: ['*'],
        pathPrefix: null,
        priority: 0,
        hitCount: 892,
        createdAt: new Date(Date.now() - 86400000).toISOString(),
        expiresAt: null,
        description: 'Default deny (catch-all)',
      },
    ];

    setRules(mockRules);

    // Simulate live stats
    const interval = setInterval(() => {
      setStats(prev => ({
        totalPackets: prev.totalPackets + Math.floor(Math.random() * 50),
        allowedPackets: prev.allowedPackets + Math.floor(Math.random() * 40),
        droppedPackets: prev.droppedPackets + Math.floor(Math.random() * 10),
        httpInspections: prev.httpInspections + Math.floor(Math.random() * 20),
        activeConnections: 3 + Math.floor(Math.random() * 5),
        bytesInspected: prev.bytesInspected + Math.floor(Math.random() * 50000),
      }));

      // Simulate hit count updates
      setRules(prev =>
        prev.map(rule => ({
          ...rule,
          hitCount: rule.hitCount + (rule.action === 'allow' && Math.random() > 0.6
            ? Math.floor(Math.random() * 5)
            : rule.action === 'deny' && Math.random() > 0.9
              ? 1
              : 0),
        }))
      );
    }, 2000);

    return () => clearInterval(interval);
  }, [effectiveAgentId]);

  const formatBytes = (bytes: number): string => {
    if (bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
  };

  const formatNumber = (n: number): string => {
    if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`;
    if (n >= 1000) return `${(n / 1000).toFixed(1)}K`;
    return n.toString();
  };

  const handleAddRule = () => {
    const rule: AclRule = {
      id: `rule-${Date.now().toString(36)}`,
      agentId: effectiveAgentId,
      action: newRule.action,
      host: newRule.host,
      port: newRule.port ? parseInt(newRule.port) : null,
      methods: newRule.methods === '*' ? ['*'] : newRule.methods.split(',').map(m => m.trim() as HttpMethod),
      pathPrefix: newRule.pathPrefix || null,
      priority: 50,
      hitCount: 0,
      createdAt: new Date().toISOString(),
      expiresAt: null,
      description: newRule.description,
    };

    setRules(prev => [...prev, rule].sort((a, b) => b.priority - a.priority));
    setShowAddRule(false);
    setNewRule({ action: 'allow', host: '', port: '', methods: '*', pathPrefix: '', description: '' });
  };

  const allowRules = rules.filter(r => r.action === 'allow');
  const denyRules = rules.filter(r => r.action === 'deny');

  return (
    <div style={{ fontFamily: 'system-ui, -apple-system, sans-serif', padding: '24px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '20px' }}>
        <div>
          <h2 style={{ margin: '0 0 4px 0', fontSize: '24px', fontWeight: 700 }}>
            Network Firewall
          </h2>
          <p style={{ margin: 0, color: '#6B7280' }}>
            Per-agent API-level firewall rules for <code>{effectiveAgentId}</code>
          </p>
        </div>
        <button
          onClick={() => setShowAddRule(!showAddRule)}
          style={{
            padding: '8px 16px',
            borderRadius: '8px',
            border: 'none',
            background: '#1F2937',
            color: '#FFFFFF',
            fontSize: '13px',
            fontWeight: 500,
            cursor: 'pointer',
          }}
        >
          + Add Rule
        </button>
      </div>

      {/* Stats cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '12px', marginBottom: '24px' }}>
        {[
          { label: 'Packets', value: formatNumber(stats.totalPackets), sub: `${formatNumber(stats.allowedPackets)} allowed / ${formatNumber(stats.droppedPackets)} dropped` },
          { label: 'HTTP Inspections', value: formatNumber(stats.httpInspections), sub: `${stats.activeConnections} active connections` },
          { label: 'Data Inspected', value: formatBytes(stats.bytesInspected), sub: `${rules.length} rules active` },
        ].map((stat, i) => (
          <div key={i} style={{
            border: '1px solid #E5E7EB',
            borderRadius: '12px',
            padding: '14px 16px',
          }}>
            <div style={{ fontSize: '11px', color: '#9CA3AF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              {stat.label}
            </div>
            <div style={{ fontSize: '22px', fontWeight: 700, margin: '4px 0 2px 0' }}>{stat.value}</div>
            <div style={{ fontSize: '11px', color: '#9CA3AF' }}>{stat.sub}</div>
          </div>
        ))}
      </div>

      {/* Add rule form */}
      {showAddRule && (
        <div style={{
          border: '1px solid #3B82F6',
          borderRadius: '12px',
          padding: '20px',
          marginBottom: '20px',
          background: '#F8FAFC',
        }}>
          <h4 style={{ margin: '0 0 14px 0', fontSize: '14px', fontWeight: 600 }}>New Rule</h4>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr 1fr 1fr', gap: '10px', alignItems: 'end' }}>
            <div>
              <label style={{ fontSize: '11px', color: '#6B7280', display: 'block', marginBottom: '4px' }}>Action</label>
              <select
                value={newRule.action}
                onChange={e => setNewRule(p => ({ ...p, action: e.target.value as RuleAction }))}
                style={{ width: '100%', padding: '7px', borderRadius: '6px', border: '1px solid #D1D5DB', fontSize: '13px' }}
              >
                <option value="allow">Allow</option>
                <option value="deny">Deny</option>
              </select>
            </div>
            <div>
              <label style={{ fontSize: '11px', color: '#6B7280', display: 'block', marginBottom: '4px' }}>Host</label>
              <input
                value={newRule.host}
                onChange={e => setNewRule(p => ({ ...p, host: e.target.value }))}
                placeholder="api.example.com or *.example.com"
                style={{ width: '100%', padding: '7px', borderRadius: '6px', border: '1px solid #D1D5DB', fontSize: '13px', boxSizing: 'border-box' }}
              />
            </div>
            <div>
              <label style={{ fontSize: '11px', color: '#6B7280', display: 'block', marginBottom: '4px' }}>Methods</label>
              <input
                value={newRule.methods}
                onChange={e => setNewRule(p => ({ ...p, methods: e.target.value }))}
                placeholder="GET,POST or *"
                style={{ width: '100%', padding: '7px', borderRadius: '6px', border: '1px solid #D1D5DB', fontSize: '13px', boxSizing: 'border-box' }}
              />
            </div>
            <div>
              <label style={{ fontSize: '11px', color: '#6B7280', display: 'block', marginBottom: '4px' }}>Port</label>
              <input
                value={newRule.port}
                onChange={e => setNewRule(p => ({ ...p, port: e.target.value }))}
                placeholder="443"
                style={{ width: '100%', padding: '7px', borderRadius: '6px', border: '1px solid #D1D5DB', fontSize: '13px', boxSizing: 'border-box' }}
              />
            </div>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '10px', marginTop: '10px', alignItems: 'end' }}>
            <div>
              <label style={{ fontSize: '11px', color: '#6B7280', display: 'block', marginBottom: '4px' }}>Path Prefix</label>
              <input
                value={newRule.pathPrefix}
                onChange={e => setNewRule(p => ({ ...p, pathPrefix: e.target.value }))}
                placeholder="/v1/"
                style={{ width: '100%', padding: '7px', borderRadius: '6px', border: '1px solid #D1D5DB', fontSize: '13px', boxSizing: 'border-box' }}
              />
            </div>
            <div>
              <label style={{ fontSize: '11px', color: '#6B7280', display: 'block', marginBottom: '4px' }}>Description</label>
              <input
                value={newRule.description}
                onChange={e => setNewRule(p => ({ ...p, description: e.target.value }))}
                placeholder="Rule description"
                style={{ width: '100%', padding: '7px', borderRadius: '6px', border: '1px solid #D1D5DB', fontSize: '13px', boxSizing: 'border-box' }}
              />
            </div>
          </div>
          <div style={{ display: 'flex', gap: '8px', marginTop: '14px' }}>
            <button
              onClick={handleAddRule}
              disabled={!newRule.host}
              style={{
                padding: '7px 16px',
                borderRadius: '6px',
                border: 'none',
                background: newRule.host ? '#1F2937' : '#D1D5DB',
                color: '#FFFFFF',
                fontSize: '13px',
                cursor: newRule.host ? 'pointer' : 'not-allowed',
              }}
            >
              Add
            </button>
            <button
              onClick={() => setShowAddRule(false)}
              style={{
                padding: '7px 16px',
                borderRadius: '6px',
                border: '1px solid #D1D5DB',
                background: '#FFFFFF',
                color: '#374151',
                fontSize: '13px',
                cursor: 'pointer',
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Rules table */}
      <div style={{ marginBottom: '24px' }}>
        <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 10px 0', color: '#059669' }}>
          Allow Rules ({allowRules.length})
        </h3>
        <div style={{ display: 'grid', gap: '8px' }}>
          {allowRules.map(rule => (
            <RuleRow key={rule.id} rule={rule} />
          ))}
        </div>
      </div>

      <div>
        <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 10px 0', color: '#DC2626' }}>
          Deny Rules ({denyRules.length})
        </h3>
        <div style={{ display: 'grid', gap: '8px' }}>
          {denyRules.map(rule => (
            <RuleRow key={rule.id} rule={rule} />
          ))}
        </div>
      </div>
    </div>
  );
};

/** Renders a single ACL rule row. */
const RuleRow: React.FC<{ rule: AclRule }> = ({ rule }) => {
  const colors = actionColors[rule.action];
  const isExpiringSoon = rule.expiresAt &&
    new Date(rule.expiresAt).getTime() - Date.now() < 3600000 &&
    new Date(rule.expiresAt).getTime() > Date.now();

  return (
    <div style={{
      border: `1px solid ${colors.border}`,
      borderRadius: '8px',
      padding: '12px 16px',
      background: '#FFFFFF',
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <span style={{
            padding: '2px 8px',
            borderRadius: '4px',
            fontSize: '11px',
            fontWeight: 600,
            textTransform: 'uppercase',
            background: colors.bg,
            color: colors.text,
          }}>
            {rule.action}
          </span>
          <code style={{ fontSize: '13px', fontWeight: 600 }}>{rule.host}</code>
          {rule.port && (
            <span style={{ fontSize: '12px', color: '#6B7280' }}>:{rule.port}</span>
          )}
          <div style={{ display: 'flex', gap: '3px' }}>
            {rule.methods.map(m => (
              <span key={m} style={{
                padding: '1px 6px',
                borderRadius: '3px',
                fontSize: '10px',
                fontWeight: 500,
                background: '#F3F4F6',
                color: '#374151',
              }}>
                {m}
              </span>
            ))}
          </div>
          {rule.pathPrefix && (
            <code style={{ fontSize: '12px', color: '#6B7280' }}>{rule.pathPrefix}</code>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          {isExpiringSoon && (
            <span style={{ fontSize: '11px', color: '#D97706', fontWeight: 500 }}>
              Expiring soon
            </span>
          )}
          <span style={{ fontSize: '12px', color: '#9CA3AF' }}>
            {rule.hitCount.toLocaleString()} hits
          </span>
          <span style={{
            fontSize: '11px',
            color: '#9CA3AF',
            background: '#F3F4F6',
            padding: '2px 6px',
            borderRadius: '3px',
          }}>
            P{rule.priority}
          </span>
        </div>
      </div>
      {rule.description && (
        <div style={{ fontSize: '12px', color: '#9CA3AF', marginTop: '6px' }}>
          {rule.description}
        </div>
      )}
    </div>
  );
};

export default NetworkRules;

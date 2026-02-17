import React, { useState } from 'react';
import SandboxOverview from './components/SandboxOverview';
import ResourceMonitor from './components/ResourceMonitor';
import CapabilityViewer from './components/CapabilityViewer';
import NetworkRules from './components/NetworkRules';

type Tab = 'sandboxes' | 'resources' | 'capabilities' | 'network';

const tabs: { id: Tab; label: string }[] = [
  { id: 'sandboxes', label: 'Sandboxes' },
  { id: 'resources', label: 'Resources' },
  { id: 'capabilities', label: 'Capabilities' },
  { id: 'network', label: 'Network' },
];

const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<Tab>('sandboxes');
  const [agentId] = useState('forge-agent-001');

  return (
    <div style={{
      minHeight: '100vh',
      background: '#FAFAFA',
      fontFamily: 'system-ui, -apple-system, sans-serif',
    }}>
      {/* Header */}
      <header style={{
        background: '#111827',
        color: '#FFFFFF',
        padding: '16px 32px',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <span style={{ fontSize: '24px', fontWeight: 800, letterSpacing: '-0.5px' }}>
            FORGE
          </span>
          <span style={{
            fontSize: '12px',
            padding: '2px 8px',
            borderRadius: '4px',
            background: '#374151',
            color: '#9CA3AF',
            fontWeight: 500,
          }}>
            v0.1.0
          </span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
          <span style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '6px',
            fontSize: '13px',
            color: '#9CA3AF',
          }}>
            <span style={{
              width: '8px',
              height: '8px',
              borderRadius: '50%',
              background: '#10B981',
              display: 'inline-block',
            }} />
            Governor Active
          </span>
          <code style={{
            fontSize: '12px',
            color: '#6B7280',
            background: '#1F2937',
            padding: '4px 10px',
            borderRadius: '4px',
          }}>
            {agentId}
          </code>
        </div>
      </header>

      {/* Navigation tabs */}
      <nav style={{
        background: '#FFFFFF',
        borderBottom: '1px solid #E5E7EB',
        padding: '0 32px',
        display: 'flex',
        gap: '0',
      }}>
        {tabs.map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            style={{
              padding: '14px 20px',
              border: 'none',
              borderBottom: `2px solid ${activeTab === tab.id ? '#3B82F6' : 'transparent'}`,
              background: 'none',
              color: activeTab === tab.id ? '#1F2937' : '#6B7280',
              fontSize: '14px',
              fontWeight: activeTab === tab.id ? 600 : 400,
              cursor: 'pointer',
              transition: 'color 0.15s, border-color 0.15s',
            }}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      {/* Content */}
      <main style={{ maxWidth: '1200px', margin: '0 auto', padding: '24px 32px' }}>
        {activeTab === 'sandboxes' && <SandboxOverview />}
        {activeTab === 'resources' && <ResourceMonitor agentId={agentId} />}
        {activeTab === 'capabilities' && <CapabilityViewer agentId={agentId} />}
        {activeTab === 'network' && <NetworkRules agentId={agentId} />}
      </main>

      {/* Footer */}
      <footer style={{
        padding: '16px 32px',
        textAlign: 'center',
        fontSize: '12px',
        color: '#9CA3AF',
        borderTop: '1px solid #E5E7EB',
      }}>
        FORGE Sandbox Dashboard -- Bare-Metal Microkernel for AI Agent Sandboxing
      </footer>
    </div>
  );
};

export default App;

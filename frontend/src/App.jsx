import React, { useEffect, useState } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { RealtimeProvider } from './context/RealtimeContext';
import { Layout } from './components/Layout';
import { LoginModal } from './components/LoginModal';
import { DashboardPage } from './pages/DashboardPage';
import { SecurityEventsPage } from './pages/SecurityEventsPage';
import { ThreatDetectionPage } from './pages/ThreatDetectionPage';
import { DetectionRuleManagementPage } from './pages/DetectionRuleManagementPage';
import { AttackSimulationPage } from './pages/AttackSimulationPage';
import { PlaybookManagementPage } from './pages/PlaybookManagementPage';
import { SecurityAlertsPage } from './pages/SecurityAlertsPage';
import { IncidentManagementPage } from './pages/IncidentManagementPage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { MitreAttackPage } from './pages/MitreAttackPage';
import { ThreatHuntingPage } from './pages/ThreatHuntingPage';
import { EndpointAssetsPage } from './pages/EndpointAssetsPage';
import { api } from './services/api';

function SocConsole() {
  const { user, loading } = useAuth();
  const [activeTab, setActiveTab] = useState('dashboard');
  const [splunkStatus, setSplunkStatus] = useState(null);
  const [notifications, setNotifications] = useState([]);

  const refreshShellTelemetry = async () => {
    if (!user) return;
    try {
      const [sp, alerts] = await Promise.all([api.getSplunkStatus(), api.listAlerts()]);
      setSplunkStatus(sp);
      setNotifications(alerts.slice(0, 12));
    } catch {
      // Handled per-page
    }
  };

  useEffect(() => {
    if (user) {
      refreshShellTelemetry();
    }
  }, [user]);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center font-mono text-sm text-cyan-400">
        Loading WARDEN SOC Console...
      </div>
    );
  }

  if (!user) {
    return <LoginModal />;
  }

  const renderPage = () => {
    switch (activeTab) {
      case 'dashboard':
        return <DashboardPage onNavigate={setActiveTab} onDataUpdated={refreshShellTelemetry} />;
      case 'events':
        return <SecurityEventsPage onDataUpdated={refreshShellTelemetry} />;
      case 'detection':
        return <ThreatDetectionPage onDataUpdated={refreshShellTelemetry} />;
      case 'rule-lifecycle':
        return <DetectionRuleManagementPage />;
      case 'simulation':
        return <AttackSimulationPage onDataUpdated={refreshShellTelemetry} />;
      case 'playbooks':
        return <PlaybookManagementPage />;
      case 'mitre':
        return <MitreAttackPage onNavigate={setActiveTab} />;
      case 'hunting':
        return <ThreatHuntingPage />;
      case 'alerts':
        return <SecurityAlertsPage onDataUpdated={refreshShellTelemetry} onNavigate={setActiveTab} />;
      case 'incidents':
        return <IncidentManagementPage onDataUpdated={refreshShellTelemetry} />;
      case 'endpoints':
        return <EndpointAssetsPage />;
      case 'intel':
        return <ThreatIntelligencePage />;
      case 'reports':
        return <ReportsPage />;
      case 'settings':
        return <SettingsPage onDataUpdated={refreshShellTelemetry} />;
      default:
        return <DashboardPage onNavigate={setActiveTab} onDataUpdated={refreshShellTelemetry} />;
    }
  };

  return (
    <RealtimeProvider splunkStatus={splunkStatus}>
      <Layout
        activeTab={activeTab}
        onTabChange={setActiveTab}
        splunkStatus={splunkStatus}
        notifications={notifications}
      >
        {renderPage()}
      </Layout>
    </RealtimeProvider>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <SocConsole />
    </AuthProvider>
  );
}

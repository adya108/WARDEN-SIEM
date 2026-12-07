import React, { createContext, useContext, useEffect, useRef, useState } from 'react';
import { useAuth } from './AuthContext';
import { getStoredToken } from '../services/api';

const RealtimeContext = createContext(null);

function resolveWsUrl(token) {
  const apiBase = import.meta.env.VITE_API_BASE_URL || '/api';
  if (apiBase.startsWith('http://') || apiBase.startsWith('https://')) {
    const u = new URL(apiBase);
    const proto = u.protocol === 'https:' ? 'wss:' : 'ws:';
    const basePath = u.pathname.replace(/\/$/, '');
    return `${proto}//${u.host}${basePath}/ws/soc?token=${encodeURIComponent(token)}`;
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/api/ws/soc?token=${encodeURIComponent(token)}`;
}

export function RealtimeProvider({ children, splunkStatus }) {
  const { user } = useAuth();
  const [wsConnected, setWsConnected] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [lastSplunkSyncAt, setLastSplunkSyncAt] = useState(null);
  const [streamTick, setStreamTick] = useState(0);
  const [lastEventType, setLastEventType] = useState(null);

  const wsRef = useRef(null);
  const seenIdsRef = useRef(new Set());
  const reconnectTimerRef = useRef(null);

  useEffect(() => {
    if (!user) {
      setWsConnected(false);
      return;
    }

    let cancelled = false;
    let attempt = 0;

    const connect = () => {
      if (cancelled) return;
      const token = getStoredToken();
      if (!token) return;

      const ws = new WebSocket(resolveWsUrl(token));
      wsRef.current = ws;

      ws.onopen = () => {
        attempt = 0;
        setWsConnected(true);
      };

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.event === 'pong') return;

          if (msg.event === 'connection.established') {
            if (msg.data?.last_splunk_sync_at) {
              setLastSplunkSyncAt(msg.data.last_splunk_sync_at);
            }
            return;
          }

          if (msg.event === 'splunk.sync_completed') {
            setLastSplunkSyncAt(msg.timestamp);
          }

          if (msg.notification_id) {
            if (seenIdsRef.current.has(msg.notification_id)) return;
            seenIdsRef.current.add(msg.notification_id);
          }

          setLastEventType(msg.event);
          setStreamTick((t) => t + 1);

          const notifItem = {
            id: msg.notification_id || `${msg.event}-${Date.now()}`,
            event: msg.event,
            timestamp: msg.timestamp,
            data: msg.data || {},
            read: false,
          };
          setNotifications((prev) => [notifItem, ...prev].slice(0, 40));
          setUnreadCount((c) => c + 1);
        } catch {
          // ignore malformed non-JSON frame
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (!cancelled) {
          const delay = Math.min(10000, 1500 * Math.pow(1.5, attempt));
          attempt += 1;
          reconnectTimerRef.current = setTimeout(connect, delay);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    connect();
    const heartbeat = setInterval(() => {
      if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
        wsRef.current.send('ping');
      }
    }, 25000);

    return () => {
      cancelled = true;
      clearInterval(heartbeat);
      if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
      if (wsRef.current) wsRef.current.close();
    };
  }, [user]);

  const markAllRead = () => {
    setUnreadCount(0);
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
  };

  // Accurate connection state: never label simulated updates as live Splunk streaming
  let connectionState = 'DISCONNECTED';
  if (wsConnected) {
    connectionState = splunkStatus?.connected ? 'LIVE' : 'SIMULATED';
  }

  return (
    <RealtimeContext.Provider
      value={{
        wsConnected,
        connectionState,
        notifications,
        unreadCount,
        markAllRead,
        lastSplunkSyncAt,
        streamTick,
        lastEventType,
      }}
    >
      {children}
    </RealtimeContext.Provider>
  );
}

export function useRealtime() {
  return useContext(RealtimeContext);
}

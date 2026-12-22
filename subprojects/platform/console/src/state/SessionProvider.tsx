import { useCallback, useMemo, useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { getActiveRole, setActiveRole } from '../api/client';
import { fetchSession } from '../api/workbench';
import { useTranslation } from '../i18n/useTranslation';
import type { Role, SessionPayload } from '../api/types';
import { SessionContext, type SessionState, type TimeZoneMode } from './sessionContext';

const TIME_ZONE_STORAGE_KEY = 'highwall.workbench.timezone';

const ROLE_RANK: Record<Role, number> = { viewer: 0, analyst: 1, responder: 2, admin: 3 };

function readTimeZone(): TimeZoneMode {
  try {
    const stored = window.sessionStorage.getItem(TIME_ZONE_STORAGE_KEY);
    return stored === 'utc' ? 'utc' : 'local';
  } catch {
    return 'local';
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [role, setRoleState] = useState<Role>(() => getActiveRole());
  const [timeZone, setTimeZoneState] = useState<TimeZoneMode>(() => readTimeZone());
  const { language } = useTranslation();

  const sessionQuery = useQuery({
    queryKey: ['session', role],
    queryFn: fetchSession,
    refetchInterval: 30_000,
  });

  const setRole = useCallback((next: Role) => {
    setActiveRole(next);
    setRoleState(next);
  }, []);

  const setTimeZone = useCallback((mode: TimeZoneMode) => {
    setTimeZoneState(mode);
    try {
      window.sessionStorage.setItem(TIME_ZONE_STORAGE_KEY, mode);
    } catch {
      // Storage is optional.
    }
  }, []);

  const formatTimestamp = useCallback(
    (value: string | null | undefined) => {
      if (!value) {
        return '—';
      }
      const parsed = new Date(value);
      if (Number.isNaN(parsed.getTime())) {
        return '—';
      }
      if (timeZone === 'utc') {
        return `${parsed.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
      }
      return parsed.toLocaleString(language === 'zh-CN' ? 'zh-CN' : 'en-US', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
    },
    [language, timeZone],
  );

  const refreshSession = useCallback(() => {
    void sessionQuery.refetch();
  }, [sessionQuery]);

  // A failed refresh must not keep an outdated identity on screen. The
  // session is cleared so the interface falls back to the unknown state.
  const session: SessionPayload | null = sessionQuery.isError ? null : (sessionQuery.data?.data ?? null);

  // The role that decides the capabilities is the role of the session in live
  // mode. The local role only drives the demo switcher. Without a session the
  // least privileged role is assumed.
  const effectiveRole: Role = session ? (session.demo ? role : session.role) : 'viewer';

  const value = useMemo<SessionState>(() => {
    const rank = ROLE_RANK[effectiveRole];
    return {
      role,
      effectiveRole,
      setRole,
      timeZone,
      setTimeZone,
      formatTimestamp,
      canEditCases: rank >= ROLE_RANK.analyst,
      canDecideApprovals: rank >= ROLE_RANK.responder,
      canCreatePlans: rank >= ROLE_RANK.analyst,
      canExport: rank >= ROLE_RANK.analyst,
      canReadAudit: rank >= ROLE_RANK.admin,
      session,
      sessionError: sessionQuery.error instanceof Error ? sessionQuery.error.message : null,
      refreshSession,
    };
  }, [
    effectiveRole,
    formatTimestamp,
    refreshSession,
    role,
    session,
    sessionQuery.error,
    setRole,
    setTimeZone,
    timeZone,
  ]);

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

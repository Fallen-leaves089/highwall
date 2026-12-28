import { createContext } from 'react';
import type { Role, SessionPayload } from '../api/types';

export type TimeZoneMode = 'local' | 'utc';

export interface SessionState {
  role: Role;
  effectiveRole: Role;
  setRole: (role: Role) => void;
  timeZone: TimeZoneMode;
  setTimeZone: (mode: TimeZoneMode) => void;
  formatTimestamp: (value: string | null | undefined) => string;
  canEditCases: boolean;
  canDecideApprovals: boolean;
  canCreatePlans: boolean;
  canExport: boolean;
  canReadAudit: boolean;
  session: SessionPayload | null;
  sessionError: string | null;
  refreshSession: () => void;
}

export const SessionContext = createContext<SessionState | null>(null);

/**
 * API client for the HighWall APT Workbench console API.
 *
 * Security rules enforced here:
 * - No credential is ever stored in localStorage, sessionStorage or a URL.
 * - Only the demo role name is sent, and only as a request header.
 * - Error envelopes are converted into typed errors without stack traces.
 */

import type { Envelope, ListResult, Role } from './types';

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '/api/v1';

const ROLE_STORAGE_KEY = 'highwall.workbench.role';

export const ROLES: Role[] = ['viewer', 'analyst', 'responder', 'admin'];

export const DEFAULT_ROLE: Role = 'analyst';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly fields: Record<string, string>;
  readonly requestId: string;

  constructor(
    status: number,
    code: string,
    message: string,
    fields: Record<string, string> = {},
    requestId = '',
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.fields = fields;
    this.requestId = requestId;
  }

  get isPermission(): boolean {
    return this.status === 403;
  }

  get isNotFound(): boolean {
    return this.status === 404;
  }
}

function isRole(value: string | null): value is Role {
  return value !== null && (ROLES as string[]).includes(value);
}

function readStoredRole(): Role {
  try {
    const stored = window.sessionStorage.getItem(ROLE_STORAGE_KEY);
    return isRole(stored) ? stored : DEFAULT_ROLE;
  } catch {
    return DEFAULT_ROLE;
  }
}

let activeRole: Role = readStoredRole();

export function getActiveRole(): Role {
  return activeRole;
}

export function setActiveRole(role: Role): void {
  activeRole = role;
  try {
    window.sessionStorage.setItem(ROLE_STORAGE_KEY, role);
  } catch {
    // Storage is optional; the demo role still applies to the current page.
  }
}

function buildHeaders(init: RequestInit): Headers {
  const headers = new Headers(init.headers);
  headers.set('accept', 'application/json');
  headers.set('x-workbench-role', activeRole);
  if (init.body !== undefined && init.body !== null) {
    headers.set('content-type', 'application/json');
  }
  return headers;
}

async function requestEnvelope<T>(path: string, init: RequestInit = {}): Promise<Envelope<T>> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: buildHeaders(init),
      credentials: 'same-origin',
    });
  } catch {
    throw new ApiError(
      0,
      'network_error',
      'The console API is unreachable. Confirm that the backend is running, then retry.',
    );
  }

  if (!response.ok) {
    let code = 'request_failed';
    let message = `The request failed with status ${response.status}.`;
    let fields: Record<string, string> = {};
    let requestId = response.headers.get('x-request-id') ?? '';
    try {
      const body = (await response.json()) as {
        error?: { code?: string; message?: string; fields?: Record<string, string>; request_id?: string };
      };
      if (body && body.error) {
        code = body.error.code ?? code;
        message = body.error.message ?? message;
        fields = body.error.fields ?? {};
        requestId = body.error.request_id ?? requestId;
      }
    } catch {
      // Keep the generic message; never surface a raw response body.
    }
    throw new ApiError(response.status, code, message, fields, requestId);
  }

  return (await response.json()) as Envelope<T>;
}

export async function getEnvelope<T>(path: string): Promise<Envelope<T>> {
  return requestEnvelope<T>(path, { method: 'GET' });
}

export async function postEnvelope<T>(
  path: string,
  body: unknown,
  headers?: HeadersInit,
): Promise<Envelope<T>> {
  return requestEnvelope<T>(path, { method: 'POST', body: JSON.stringify(body), headers });
}

export async function patchEnvelope<T>(path: string, body: unknown): Promise<Envelope<T>> {
  return requestEnvelope<T>(path, { method: 'PATCH', body: JSON.stringify(body) });
}

export async function getList<T>(path: string): Promise<ListResult<T>> {
  const envelope = await getEnvelope<T[]>(path);
  return {
    items: envelope.data ?? [],
    meta: envelope.meta,
  };
}

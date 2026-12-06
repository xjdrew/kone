import type { Notice } from "./model";
import { recordStatusError } from "./status-history";
export interface ClientError {
  code: string;
  status: number;
  details: Notice;
  uncertain?: boolean;
}
// Status owns history and repeat counts. This buffer only suppresses repeated
// toasts, including after dismissal; retain the existing 100-error boundary.
let recent: ClientError[] = [];
let snapshot: ClientError | null = null;
const listeners = new Set<() => void>();
const seen = new WeakSet<object>();
export function globalError(error: ClientError) {
  return (
    !["session_changed", "unauthorized"].includes(error.code) &&
    (error.status === 0 || error.status >= 500 || error.code === "invalid_response")
  );
}
function publish() {
  for (const listener of listeners) listener();
}
export function recordError(error: ClientError, hasActivity = false) {
  if (!globalError(error) || seen.has(error)) return;
  seen.add(error);
  if (!hasActivity) recordStatusError(error);
  if (
    recent.some(
      (e) =>
        e.code === error.code &&
        e.details.details === error.details.details &&
        e.uncertain === error.uncertain,
    )
  )
    return;
  recent = [error, ...recent].slice(0, 100);
  snapshot = error;
  publish();
}
export function dismissError() {
  snapshot = null;
  publish();
}
export function clearErrors() {
  recent = [];
  dismissError();
}
export function errorSnapshot() {
  return snapshot;
}
export function subscribeErrors(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

import type { Operation } from "./model";
import type { ClientError } from "./error-history";
import { newID } from "./browser";

export interface Activity {
  key: string;
  target?: string;
}
export interface StatusEntry extends Activity {
  id: string;
  status: "running" | "succeeded" | "failed" | "canceled" | "unknown" | "warning";
  first: number;
  last: number;
  count: number;
  result?: string;
  details?: string;
  errorCode?: string;
  uncertain?: boolean;
  authorizationExpected?: boolean;
  operationId?: string;
  stage?: string;
  version?: number;
  probes?: { total: number; failed: number };
}
const storageKey = "kone.status-history.v1";
const limit = 100;
export function readStatusHistory(raw: string | null): StatusEntry[] {
  try {
    const values: unknown = JSON.parse(raw ?? "[]");
    if (!Array.isArray(values)) return [];
    return values
      .filter(
        (value): value is StatusEntry =>
          !!value &&
          typeof value === "object" &&
          typeof value.id === "string" &&
          typeof value.key === "string" &&
          typeof value.first === "number" &&
          Number.isFinite(value.first) &&
          Math.abs(value.first) <= 8.64e15 &&
          typeof value.last === "number" &&
          Number.isFinite(value.last) &&
          Math.abs(value.last) <= 8.64e15 &&
          typeof value.count === "number" &&
          ["target", "result", "details", "errorCode", "operationId", "stage"].every(
            (key) => value[key] === undefined || typeof value[key] === "string",
          ) &&
          ["running", "succeeded", "failed", "canceled", "unknown", "warning"].includes(
            value.status,
          ),
      )
      .slice(0, limit)
      .map((entry) =>
        entry.status === "running" && !entry.operationId
          ? { ...entry, status: "unknown", result: "common.uncertain" }
          : entry,
      );
  } catch {
    return [];
  }
}
function restore() {
  try {
    return readStatusHistory(sessionStorage.getItem(storageKey));
  } catch {
    return [];
  }
}
let entries = restore();
const listeners = new Set<() => void>();
const undos = new Map<string, () => Promise<void>>();
function publish() {
  try {
    sessionStorage.setItem(storageKey, JSON.stringify(entries));
  } catch {
    /* Memory remains usable. */
  }
  for (const id of undos.keys()) if (!entries.some((entry) => entry.id === id)) undos.delete(id);
  listeners.forEach((listener) => listener());
}
export function statusSnapshot() {
  return entries;
}
export function subscribeStatus(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
export function beginStatus(activity: Activity) {
  const now = Date.now();
  const id = newID();
  const entry: StatusEntry = {
    ...activity,
    target: activity.target?.slice(0, 500),
    id,
    status: "running",
    first: now,
    last: now,
    count: 1,
  };
  entries = [entry, ...entries];
  if (entries.length > limit) {
    let expired = -1;
    for (let index = entries.length - 1; index >= 0; index--) {
      const item = entries[index]!;
      if (item.status !== "running" && !(item.operationId && item.status === "unknown")) {
        expired = index;
        break;
      }
    }
    entries.splice(expired >= 0 ? expired : entries.length - 1, 1);
  }
  publish();
  return id;
}
export function updateStatus(id: string, patch: Partial<StatusEntry>) {
  entries = entries.map((entry) =>
    entry.id === id ? { ...entry, ...patch, last: Date.now() } : entry,
  );
  publish();
}
export function finishStatus(id: string, data: unknown) {
  const value = data && typeof data === "object" ? (data as Record<string, unknown>) : {};
  if (
    typeof value.id === "string" &&
    typeof value.kind === "string" &&
    typeof value.status === "string"
  ) {
    updateOperation(data as Operation, id);
    return;
  }
  updateStatus(id, {
    status: value.apply_error ? "warning" : value.valid === false ? "failed" : "succeeded",
    version: typeof value.version === "number" ? value.version : undefined,
    result: value.apply_error
      ? "common.savedNotApplied"
      : typeof value.applied === "boolean"
        ? value.applied
          ? "common.applied"
          : "common.savedPaused"
        : undefined,
    details: typeof value.apply_error === "string" ? value.apply_error.slice(0, 4000) : undefined,
  });
}
export function updateOperation(operation: Operation, id?: string) {
  const entry = entries.find((item) => (id ? item.id === id : item.operationId === operation.id));
  if (!entry) return;
  let status = ["succeeded", "failed", "canceled"].includes(operation.status)
    ? (operation.status as StatusEntry["status"])
    : "running";
  const result = operation.result;
  const rows = Array.isArray(result)
    ? result
    : result && typeof result === "object" && "results" in result && Array.isArray(result.results)
      ? result.results
      : [];
  const probes = rows.length
    ? {
        total: rows.length,
        failed: rows.filter(
          (row) =>
            row &&
            typeof row === "object" &&
            "status" in row &&
            !["reachable", "answered", "succeeded"].includes(String(row.status)),
        ).length,
      }
    : undefined;
  if (status === "succeeded" && probes?.failed) status = "warning";
  if (
    entry.status === status &&
    entry.stage === operation.stage &&
    entry.operationId === operation.id &&
    entry.probes?.total === probes?.total &&
    entry.probes?.failed === probes?.failed &&
    !entry.uncertain &&
    !entry.result &&
    entry.details === operation.error
  )
    return;
  updateStatus(entry.id, {
    operationId: operation.id,
    status,
    stage: operation.stage,
    target: entry.target || operation.target,
    errorCode: operation.error_code,
    result: undefined,
    uncertain: false,
    probes,
    details: operation.error?.slice(0, 4000),
  });
}
export function failStatus(id: string, error: ClientError) {
  updateStatus(id, {
    status: error.uncertain ? "unknown" : "failed",
    errorCode: error.code,
    uncertain: error.uncertain,
    details: (error.details.details || error.details.message)?.slice(0, 4000),
  });
}
export function recordStatusError(error: ClientError) {
  const details = (error.details.details || error.details.message)?.slice(0, 4000);
  const previous = entries.find(
    (entry) =>
      entry.key === "status.action.connection" &&
      entry.errorCode === error.code &&
      entry.details === details &&
      entry.uncertain === error.uncertain,
  );
  if (previous) {
    updateStatus(previous.id, { count: previous.count + 1 });
    return;
  }
  const id = beginStatus({ key: "status.action.connection" });
  failStatus(id, error);
}
export function recordNotice(key: string, details?: string, target?: string) {
  const id = beginStatus({ key, target });
  updateStatus(id, {
    status: key === "access.copyFailed" || key === "api.request" ? "failed" : "succeeded",
    details: details?.slice(0, 4000),
  });
}
export function attachUndo(undo: () => Promise<void>, version?: number) {
  const entry = entries.find((item) => item.version === version && item.status !== "running");
  if (entry) {
    undos.set(entry.id, undo);
    publish();
  }
}
export function statusUndo(id: string) {
  return undos.get(id);
}
export function removeUndo(id: string) {
  undos.delete(id);
  publish();
}
export function clearStatus() {
  // Running tasks must remain available for progress polling.
  entries = entries.filter(
    (entry) => entry.status === "running" || (entry.operationId && entry.status === "unknown"),
  );
  undos.clear();
  publish();
}
export function resetStatus() {
  entries = [];
  undos.clear();
  publish();
}

// Only explicit user actions enter history. Never serialize request bodies or credentials.
export function requestActivity(path: string, method: string, body: unknown): Activity | undefined {
  const route = path.split("?")[0]!;
  if (["GET", "HEAD"].includes(method)) {
    if (route === "/export") return { key: "status.action.export" };
    if (route === "/access/certificate") return { key: "status.action.certificate" };
    return;
  }
  const value = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
  const routes: Record<string, string> = {
    "/config": "saveConfig",
    "/config/apply": "apply",
    "/config/validate": "validate",
    "/config/import": "import",
    "/config/import/validate": "validateImport",
    "/config/defaults": "reset",
    "/config/undo": "rollback",
    "/policy": "policy",
    "/policy/preview": "previewPolicy",
    "/rules/simulate": "simulate",
    "/diagnostics": "diagnose",
    "/diagnostics/dns": "diagnoseDNS",
    "/outbounds/test": "testOutbound",
    "/outbounds/test-draft": "testOutbound",
    "/access/lan": value.enabled ? "enableAccess" : "disableAccess",
    "/auth/password": "password",
    "/privacy/clear": "clearObservations",
    "/geoip": "importGeoIP",
    "/geoip/rollback": "rollbackGeoIP",
    "/connection-health":
      value.action === "rule_applied"
        ? "handled"
        : ({ recheck: "recheck", handled: "handled", pin: "pin" }[String(value.action)] ??
          "health"),
    "/smart": "smart",
  };
  const lifecycle = route.match(/^\/lifecycle\/(start|pause|preflight|recover)$/)?.[1];
  const action =
    lifecycle ??
    (route.endsWith("/cancel")
      ? "cancel"
      : route.endsWith("/revoke")
        ? "revokeSession"
        : routes[route]);
  if (!action) return;
  const target = value.target ?? value.domain ?? value.name;
  return {
    key: `status.action.${action}`,
    target: typeof target === "string" ? target : undefined,
  };
}

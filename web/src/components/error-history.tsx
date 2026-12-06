import { createPortal } from "react-dom";
import { useEffect, useSyncExternalStore } from "react";
import { useTranslation } from "react-i18next";
import { dismissError, errorSnapshot, subscribeErrors, type ErrorEntry } from "../error-history";
import { Button } from "./ui";
import { useConsole } from "../context";
function Message({ entry }: { entry: ErrorEntry }) {
  const { t, i18n } = useTranslation();
  const key = `api.${entry.error.code}`;
  return (
    <>
      <strong>{t(i18n.exists(key) ? key : "api.request", entry.error.details.params ?? {})}</strong>
      {entry.error.uncertain && <p>{t("common.uncertain")}</p>}
      {(entry.error.details.details || entry.error.details.message) && (
        <details>
          <summary>{t("status.details")}</summary>
          <pre>{entry.error.details.details || entry.error.details.message}</pre>
        </details>
      )}
    </>
  );
}
export function ErrorToasts() {
  const { t } = useTranslation();
  const { tool, setTool } = useConsole();
  const state = useSyncExternalStore(subscribeErrors, errorSnapshot);
  const active = state.entries.find((e) => e.id === state.active);
  const activeId = active?.id;
  useEffect(() => {
    if (tool === "status" && activeId !== undefined) dismissError();
  }, [tool, activeId]);
  useEffect(() => {
    if (activeId === undefined) return;
    const timer = setTimeout(dismissError, 8000);
    return () => clearTimeout(timer);
  }, [activeId]);
  if (!active) return null;
  return createPortal(
    <aside className="errorToast" role="alert">
      <Message entry={active} />
      <div className="actions">
        <Button
          onClick={() => {
            setTool("status");
            dismissError();
          }}
        >
          {t("nav.status")}
        </Button>
        <Button aria-label={t("common.close")} onClick={dismissError}>
          ×
        </Button>
      </div>
    </aside>,
    document.querySelector('[role="dialog"]') ?? document.body,
  );
}

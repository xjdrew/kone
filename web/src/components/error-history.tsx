import { createPortal } from "react-dom";
import { useEffect, useSyncExternalStore } from "react";
import { useTranslation } from "react-i18next";
import { dismissError, errorSnapshot, subscribeErrors, type ClientError } from "../error-history";
import { Button } from "./ui";
import { useConsole } from "../context";
function Message({ error }: { error: ClientError }) {
  const { t, i18n } = useTranslation();
  const key = `api.${error.code}`;
  return (
    <>
      <strong>{t(i18n.exists(key) ? key : "api.request", error.details.params ?? {})}</strong>
      {error.uncertain && <p>{t("common.uncertain")}</p>}
      {(error.details.details || error.details.message) && (
        <details>
          <summary>{t("status.details")}</summary>
          <pre>{error.details.details || error.details.message}</pre>
        </details>
      )}
    </>
  );
}
export function ErrorToasts() {
  const { t } = useTranslation();
  const { tool, setTool } = useConsole();
  const active = useSyncExternalStore(subscribeErrors, errorSnapshot);
  useEffect(() => {
    if (tool === "status" && active) dismissError();
  }, [tool, active]);
  useEffect(() => {
    if (!active) return;
    const timer = setTimeout(dismissError, 8000);
    return () => clearTimeout(timer);
  }, [active]);
  if (!active) return null;
  return createPortal(
    <aside className="errorToast" role="alert">
      <Message error={active} />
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

import type { ReactNode } from "react";
import * as Dropdown from "@radix-ui/react-dropdown-menu";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api } from "../api/endpoints";
import { Button, ErrorNotice } from "../components/ui";
import { matchingTargetRules, ruleCoversHost, type RuleMatch } from "../target-rule";
import type { Config } from "../model";
import styles from "./connection-health.module.css";
import ui from "../components/ui.module.css";

export function TargetOutbound({
  target,
  children,
  config,
  busy,
  disabled,
  error,
  open,
  onOpenChange,
  onSelect,
}: {
  target: string;
  children: ReactNode;
  config: Config;
  busy: boolean;
  disabled: boolean;
  error: unknown;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelect: (match: RuleMatch, outbound: string) => void;
}) {
  const { t } = useTranslation();
  const query = useQuery({
    queryKey: ["rule-target", target],
    queryFn: ({ signal }) => api.ruleTarget(target, signal),
    staleTime: Infinity,
    enabled: open,
  });
  const template = query.data;
  const match = template && { type: template.type, pattern: template.pattern };
  const existing = match ? matchingTargetRules(config, match) : [];
  const scope =
    template?.type === "DOMAIN-SUFFIX"
      ? "suffix"
      : template?.type === "DOMAIN"
        ? "exact"
        : "address";
  return (
    <Dropdown.Root open={open} onOpenChange={onOpenChange}>
      <Dropdown.Trigger asChild>
        <Button
          tone="quiet"
          disabled={busy || disabled}
          aria-label={t("health.changeOutbound", { target })}
        >
          {children} <span aria-hidden="true">▾</span>
        </Button>
      </Dropdown.Trigger>
      <Dropdown.Portal>
        <Dropdown.Content
          className={`${ui.menu} ${styles.outboundMenu}`}
          align="end"
          sideOffset={4}
          collisionPadding={8}
          sticky="always"
          aria-label={t("health.chooseOutbound")}
          aria-labelledby={undefined}
          onEscapeKeyDown={(event) => {
            if (busy) event.preventDefault();
          }}
          onPointerDownOutside={(event) => {
            if (busy) event.preventDefault();
          }}
        >
          <Dropdown.Label className={styles.ruleSummary}>
            <strong className="mono">{target}</strong>
            {template && match && (
              <>
                <dl className={styles.ruleFields}>
                  <div>
                    <dt>{t("rules.type")}</dt>
                    <dd className="mono">{match.type}</dd>
                  </div>
                  <div>
                    <dt>{t("health.matchValue")}</dt>
                    <dd className="mono">{match.pattern}</dd>
                  </div>
                </dl>
                <p>{t(`health.match.${scope}`, { pattern: match.pattern })}</p>
                <p>
                  {existing.length
                    ? t("health.updateRules", { count: existing.length })
                    : t("health.newRule")}
                </p>
              </>
            )}
          </Dropdown.Label>
          <ErrorNotice
            error={error ?? query.error}
            retry={query.error ? () => void query.refetch() : undefined}
          />
          {query.isPending && <p className={ui.menuDescription}>{t("common.loading")}</p>}
          {match && (
            <>
              <Dropdown.Label className={ui.menuDescription}>
                {t("health.selectToSave")}
              </Dropdown.Label>
              {[{ name: "direct", enabled: true }, ...config.outbounds]
                .filter((outbound) => outbound.enabled !== false)
                .map((outbound) => (
                  <Dropdown.Item
                    key={outbound.name}
                    className={ui.menuItem}
                    disabled={busy || !template || !ruleCoversHost(template.host, match)}
                    onSelect={(event) => {
                      event.preventDefault();
                      onSelect(match, outbound.name);
                    }}
                  >
                    {outbound.name}
                  </Dropdown.Item>
                ))}
            </>
          )}
        </Dropdown.Content>
      </Dropdown.Portal>
    </Dropdown.Root>
  );
}

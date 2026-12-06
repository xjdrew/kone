// Every status-bar tool uses the same docked panel and tab registry.
export const toolTabs = ["diagnostics", "logs", "status"] as const;
export type ToolTab = (typeof toolTabs)[number];

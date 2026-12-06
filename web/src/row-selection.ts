import { useState, type ChangeEvent } from "react";

// A range follows the rendered order. Bind the selection to the view and saved revision.
export function useRowSelection(scope: string) {
  const empty = { scope, ids: new Set<string>(), anchor: "" };
  const [selection, setSelection] = useState(empty);
  if (selection.scope !== scope) setSelection(empty);

  function selectRow(id: string, order: string[], event: ChangeEvent<HTMLInputElement>) {
    const ids = new Set(selection.ids);
    const anchor = order.indexOf(selection.anchor);
    const index = order.indexOf(id);
    const range = "shiftKey" in event.nativeEvent && event.nativeEvent.shiftKey && anchor >= 0;
    for (const key of range
      ? order.slice(Math.min(anchor, index), Math.max(anchor, index) + 1)
      : [id]) {
      if (event.target.checked) ids.add(key);
      else ids.delete(key);
    }
    setSelection({ scope, ids, anchor: range ? selection.anchor : id });
  }
  return {
    selected: selection.ids,
    selectRow,
    selectAll: (ids: string[]) => setSelection({ scope, ids: new Set(ids), anchor: "" }),
  };
}

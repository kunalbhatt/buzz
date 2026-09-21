import { useEffect, useRef } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { refreshAcpRuntimes } from "./acpRuntimesQuery";
import { toast } from "sonner";

import { useAppShell } from "@/app/AppShellContext";
import { useAcpRuntimesQuery } from "./hooks";

/** Surface the runtime catalog's update requirements without opening Settings. */
export function AgentRuntimeUpdateNotice() {
  const queryClient = useQueryClient();
  const { data: runtimes } = useAcpRuntimesQuery();
  const { onOpenSettings } = useAppShell();
  const notified = useRef(new Set<string>());

  useEffect(() => {
    // Startup already warms discovery; leave the hot catalog query process-free.
    const timer = window.setInterval(
      () => {
        void refreshAcpRuntimes(queryClient);
      },
      6 * 60 * 60 * 1000,
    );
    return () => window.clearInterval(timer);
  }, [queryClient]);

  useEffect(() => {
    if (!onOpenSettings) return;
    for (const runtime of runtimes ?? []) {
      const id = `agent-runtime-update-${runtime.id}`;
      if (runtime.availability !== "adapter_outdated") {
        if (notified.current.delete(id)) toast.dismiss(id);
        continue;
      }
      if (notified.current.has(id)) continue;
      notified.current.add(id);
      toast.warning(`${runtime.label} update available`, {
        id,
        description: "Update the agent runtime to keep using supported models.",
        duration: Number.POSITIVE_INFINITY,
        closeButton: true,
        action: {
          label: "Review update",
          onClick: () => onOpenSettings("agents"),
        },
      });
    }
  }, [runtimes, onOpenSettings]);

  useEffect(() => {
    const ids = notified.current;
    return () => {
      for (const id of ids) toast.dismiss(id);
      ids.clear();
    };
  }, []);

  return null;
}

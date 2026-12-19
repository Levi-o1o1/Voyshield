import type { ReactNode } from "react";

export function Panel({
  title,
  subtitle,
  action,
  children,
  className = "",
}: {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-lg border border-[#e0e0df] bg-[#ffffff] ${className}`}
    >
      {(title || action) && (
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-[#e0e0df] px-5 py-4">
          <div>
            {title && (
              <h2 className="text-sm font-medium tracking-tight text-[#201f20]">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="mt-0.5 text-xs text-[#606060]">{subtitle}</p>
            )}
          </div>
          {action}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: "bg-[#141314] text-[#fcfcfd] border-[#141314]",
  HIGH: "bg-[#b91c1c]/10 text-[#991b1b] border-[#b91c1c]/30",
  MEDIUM: "bg-[#b45309]/10 text-[#92400e] border-[#b45309]/30",
  LOW: "bg-[#f7f6f6] text-[#494949] border-[#e0e0df]",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const cls = SEVERITY_STYLES[severity.toUpperCase()] ?? SEVERITY_STYLES.LOW;
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-wide ${cls}`}
    >
      {severity.toUpperCase()}
    </span>
  );
}

const STATUS_STYLES: Record<string, string> = {
  OPEN: "bg-[#b91c1c]/10 text-[#991b1b] border-[#b91c1c]/30",
  PENDING_APPROVAL: "bg-[#b45309]/10 text-[#92400e] border-[#b45309]/30",
  VERIFIED_FIXED: "bg-[#047857]/10 text-[#065f46] border-[#047857]/30",
  DISMISSED: "bg-[#f7f6f6] text-[#606060] border-[#e0e0df]",
  PENDING: "bg-[#b45309]/10 text-[#92400e] border-[#b45309]/30",
  APPROVED: "bg-[#047857]/10 text-[#065f46] border-[#047857]/30",
  REJECTED: "bg-[#f7f6f6] text-[#606060] border-[#e0e0df]",
  COMPLETED: "bg-[#047857]/10 text-[#065f46] border-[#047857]/30",
  RUNNING: "bg-[#2e5bff]/10 text-[#2e5bff] border-[#2e5bff]/30",
  PAUSED_APPROVAL: "bg-[#b45309]/10 text-[#92400e] border-[#b45309]/30",
  STOPPED_SAFETY: "bg-[#b91c1c]/10 text-[#991b1b] border-[#b91c1c]/30",
  HEALTHY: "bg-[#047857]/10 text-[#065f46] border-[#047857]/30",
};

export function StatusBadge({ status }: { status: string }) {
  const cls = STATUS_STYLES[status.toUpperCase()] ?? STATUS_STYLES.DISMISSED;
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-wide ${cls}`}
    >
      {status.toUpperCase().replace("_", " ")}
    </span>
  );
}

const INVENTORY_STYLES: Record<string, string> = {
  ACTIVE: "bg-[#f7f6f6] text-[#201f20] border-[#e0e0df]",
  ZOMBIE: "bg-[#141314] text-[#fcfcfd] border-[#141314]",
  SHADOW: "bg-[#2e5bff]/10 text-[#2e5bff] border-[#2e5bff]/30",
};

export function InventoryBadge({ status }: { status: string }) {
  const cls =
    INVENTORY_STYLES[status.toUpperCase()] ?? INVENTORY_STYLES.ACTIVE;
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-wide ${cls}`}
    >
      {status.toUpperCase()}
    </span>
  );
}

export function formatNumber(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return Number(value).toFixed(digits);
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return `${(Number(value) * 100).toFixed(digits)}%`;
}

export function formatTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

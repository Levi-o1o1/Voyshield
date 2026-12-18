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
      className={`rounded-xl border border-slate-800 bg-slate-900/60 shadow-lg shadow-black/20 backdrop-blur ${className}`}
    >
      {(title || action) && (
        <header className="flex items-start justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div>
            {title && (
              <h2 className="text-sm font-semibold tracking-wide text-slate-100">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="mt-1 text-xs text-slate-400">{subtitle}</p>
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
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  MEDIUM: "bg-amber-500/15 text-amber-200 border-amber-500/40",
  LOW: "bg-sky-500/15 text-sky-300 border-sky-500/40",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const cls = SEVERITY_STYLES[severity.toUpperCase()] ?? SEVERITY_STYLES.LOW;
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-bold tracking-wide ${cls}`}
    >
      {severity.toUpperCase()}
    </span>
  );
}

const STATUS_STYLES: Record<string, string> = {
  OPEN: "bg-rose-500/10 text-rose-300 border-rose-500/30",
  PENDING_APPROVAL: "bg-amber-500/10 text-amber-200 border-amber-500/30",
  VERIFIED_FIXED: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  DISMISSED: "bg-slate-500/10 text-slate-400 border-slate-500/30",
  PENDING: "bg-amber-500/10 text-amber-200 border-amber-500/30",
  APPROVED: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  REJECTED: "bg-slate-500/10 text-slate-400 border-slate-500/30",
  COMPLETED: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  RUNNING: "bg-cyan-500/10 text-cyan-300 border-cyan-500/30",
  PAUSED_APPROVAL: "bg-amber-500/10 text-amber-200 border-amber-500/30",
  STOPPED_SAFETY: "bg-rose-500/10 text-rose-300 border-rose-500/30",
};

export function StatusBadge({ status }: { status: string }) {
  const cls = STATUS_STYLES[status.toUpperCase()] ?? STATUS_STYLES.DISMISSED;
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${cls}`}
    >
      {status.toUpperCase().replace("_", " ")}
    </span>
  );
}

const INVENTORY_STYLES: Record<string, string> = {
  ACTIVE: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  ZOMBIE: "bg-fuchsia-500/10 text-fuchsia-300 border-fuchsia-500/30",
  SHADOW: "bg-cyan-500/10 text-cyan-300 border-cyan-500/30",
};

export function InventoryBadge({ status }: { status: string }) {
  const cls =
    INVENTORY_STYLES[status.toUpperCase()] ?? INVENTORY_STYLES.ACTIVE;
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${cls}`}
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

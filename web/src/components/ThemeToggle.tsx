import { Monitor, Moon, Sun } from "lucide-react";
import { useTheme, type ThemePreference } from "../hooks/useTheme.tsx";

const OPTIONS: { value: ThemePreference; label: string; icon: typeof Sun }[] = [
  { value: "light", label: "Light", icon: Sun },
  { value: "system", label: "Auto", icon: Monitor },
  { value: "dark", label: "Dark", icon: Moon },
];

export function ThemeToggle({ compact = false }: { compact?: boolean }) {
  const { preference, setPreference } = useTheme();

  return (
    <div
      role="group"
      aria-label="Color theme"
      className={`inline-flex items-center rounded-lg border border-subtle bg-surface-subtle p-0.5 ${
        compact ? "" : "w-full"
      }`}
    >
      {OPTIONS.map((opt) => {
        const Icon = opt.icon;
        const active = preference === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            onClick={() => setPreference(opt.value)}
            title={`Theme: ${opt.label}`}
            aria-label={`Switch theme to ${opt.label}`}
            aria-pressed={active}
            className={`inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition ${
              compact ? "px-2 py-1 text-[11px]" : "flex-1 px-2 py-1 text-[11px]"
            } ${
              active
                ? "bg-surface text-primary shadow-xs ring-1 ring-subtle"
                : "text-muted hover:text-primary"
            }`}
          >
            <Icon
              className={`h-3.5 w-3.5 ${active ? "text-emerald-600 dark:text-emerald-400" : ""}`}
            />
            {!compact && <span>{opt.label}</span>}
          </button>
        );
      })}
    </div>
  );
}

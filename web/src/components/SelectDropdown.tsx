import { Check, ChevronDown } from "lucide-react";
import { useEffect, useRef, useState } from "react";

export interface SelectOption {
  value: string;
  label: string;
  sublabel?: string;
  badge?: string;
  disabled?: boolean;
}

interface SelectDropdownProps {
  id?: string;
  value: string;
  onChange: (value: string) => void;
  options: SelectOption[];
  placeholder?: string;
  emptyText?: string;
  disabled?: boolean;
}

export function SelectDropdown({
  id,
  value,
  onChange,
  options,
  placeholder = "Select an option",
  emptyText = "No options available",
  disabled = false,
}: SelectDropdownProps) {
  const [open, setOpen] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(-1);
  const containerRef = useRef<HTMLDivElement>(null);

  const selected = options.find((opt) => opt.value === value) ?? null;

  useEffect(() => {
    if (!open) return;

    function handleClickOutside(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }

    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, [open]);

  function openMenu() {
    if (disabled) return;
    const selectedIdx = options.findIndex((o) => o.value === value && !o.disabled);
    const firstEnabledIdx = options.findIndex((o) => !o.disabled);
    setHighlightedIndex(selectedIdx >= 0 ? selectedIdx : firstEnabledIdx);
    setOpen(true);
  }

  function handleKeyDown(e: React.KeyboardEvent<HTMLButtonElement>) {
    if (disabled) return;

    if (e.key === "Escape") {
      if (open) {
        e.preventDefault();
        setOpen(false);
      }
      return;
    }

    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        openMenu();
        return;
      }
      const enabledIndices = options
        .map((opt, idx) => (!opt.disabled ? idx : -1))
        .filter((idx) => idx >= 0);
      if (enabledIndices.length === 0) return;

      const currentPos = enabledIndices.indexOf(highlightedIndex);
      if (e.key === "ArrowDown") {
        const nextPos = currentPos < 0 ? 0 : (currentPos + 1) % enabledIndices.length;
        setHighlightedIndex(enabledIndices[nextPos]);
      } else {
        const prevPos = currentPos <= 0 ? enabledIndices.length - 1 : currentPos - 1;
        setHighlightedIndex(enabledIndices[prevPos]);
      }
      return;
    }

    if (e.key === "Enter" || e.key === " ") {
      if (!open) {
        e.preventDefault();
        openMenu();
      } else if (
        highlightedIndex >= 0 &&
        options[highlightedIndex] &&
        !options[highlightedIndex].disabled
      ) {
        e.preventDefault();
        onChange(options[highlightedIndex].value);
        setOpen(false);
      }
    }
  }

  return (
    <div ref={containerRef} className="relative">
      <button
        id={id}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        title={
          selected ? [selected.label, selected.sublabel].filter(Boolean).join(" — ") : placeholder
        }
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={handleKeyDown}
        className={`flex w-full items-center justify-between gap-2 overflow-hidden rounded-lg border px-3 py-2 text-left text-sm transition ${
          open
            ? "border-emerald-500/60 bg-input ring-1 ring-emerald-500/20"
            : "border-subtle bg-input hover:border-strong"
        } ${disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer"} focus:border-emerald-500/60 focus:outline-none`}
      >
        <span className="flex min-w-0 flex-1 items-center gap-2 overflow-hidden">
          {selected ? (
            <>
              <span
                className={
                  selected.sublabel
                    ? "max-w-[65%] shrink-0 truncate font-medium text-primary"
                    : "min-w-0 truncate font-medium text-primary"
                }
              >
                {selected.label}
              </span>
              {selected.sublabel && (
                <span className="min-w-0 truncate font-mono text-xs text-secondary">
                  {selected.sublabel}
                </span>
              )}
              {selected.badge && (
                <span className="shrink-0 rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 text-[10px] font-medium text-secondary">
                  {selected.badge}
                </span>
              )}
            </>
          ) : (
            <span className="truncate text-muted">{placeholder}</span>
          )}
        </span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-muted transition-transform duration-150 ${
            open ? "rotate-180 text-emerald-600 dark:text-emerald-400" : ""
          }`}
        />
      </button>

      {open && (
        <div
          role="listbox"
          className="absolute left-0 right-0 top-full z-50 mt-1.5 max-h-60 overflow-y-auto rounded-lg border border-strong bg-surface p-1 shadow-xl"
        >
          {options.length === 0 ? (
            <div className="px-3 py-2.5 text-center text-xs text-muted">{emptyText}</div>
          ) : (
            options.map((opt, idx) => {
              const isSelected = opt.value === value;
              const isHighlighted = idx === highlightedIndex;
              return (
                <button
                  key={opt.value}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  disabled={opt.disabled}
                  title={[opt.label, opt.sublabel].filter(Boolean).join(" — ")}
                  onMouseEnter={() => {
                    if (!opt.disabled) setHighlightedIndex(idx);
                  }}
                  onClick={() => {
                    if (opt.disabled) return;
                    onChange(opt.value);
                    setOpen(false);
                  }}
                  className={`flex w-full items-center justify-between gap-2 overflow-hidden rounded-md px-2.5 py-2 text-left text-sm transition ${
                    opt.disabled
                      ? "cursor-not-allowed opacity-45"
                      : isSelected
                        ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                        : isHighlighted
                          ? "bg-surface-hover text-primary"
                          : "text-primary hover:bg-surface-hover"
                  }`}
                >
                  <span className="flex min-w-0 flex-1 items-center gap-2 overflow-hidden">
                    <span
                      className={
                        opt.sublabel
                          ? "max-w-[65%] shrink-0 truncate font-medium"
                          : "min-w-0 truncate font-medium"
                      }
                    >
                      {opt.label}
                    </span>
                    {opt.sublabel && (
                      <span className="min-w-0 truncate font-mono text-xs text-secondary">
                        {opt.sublabel}
                      </span>
                    )}
                    {opt.badge && (
                      <span className="shrink-0 rounded border border-subtle bg-surface-subtle px-1.5 py-0.5 text-[10px] font-medium text-secondary">
                        {opt.badge}
                      </span>
                    )}
                  </span>
                  {isSelected && (
                    <Check className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  )}
                </button>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}

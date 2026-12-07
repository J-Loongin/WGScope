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
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={handleKeyDown}
        className={`flex w-full items-center justify-between gap-2 rounded-lg border px-3 py-2 text-left text-sm transition ${
          open
            ? "border-emerald-500/60 bg-zinc-950 ring-1 ring-emerald-500/20"
            : "border-zinc-800 bg-zinc-950 hover:border-zinc-700"
        } ${disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer"} focus:border-emerald-500/60 focus:outline-none`}
      >
        <span className="flex min-w-0 items-center gap-2">
          {selected ? (
            <>
              <span className="truncate font-medium text-zinc-100">{selected.label}</span>
              {selected.sublabel && (
                <span className="shrink-0 font-mono text-xs text-zinc-400">
                  {selected.sublabel}
                </span>
              )}
              {selected.badge && (
                <span className="shrink-0 rounded border border-zinc-700 bg-zinc-800 px-1.5 py-0.5 text-[10px] font-medium text-zinc-300">
                  {selected.badge}
                </span>
              )}
            </>
          ) : (
            <span className="truncate text-zinc-500">{placeholder}</span>
          )}
        </span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-zinc-400 transition-transform duration-150 ${
            open ? "rotate-180 text-emerald-400" : ""
          }`}
        />
      </button>

      {open && (
        <div
          role="listbox"
          className="absolute left-0 right-0 top-full z-50 mt-1.5 max-h-60 overflow-y-auto rounded-lg border border-zinc-700/90 bg-zinc-900 p-1 shadow-2xl"
        >
          {options.length === 0 ? (
            <div className="px-3 py-2.5 text-center text-xs text-zinc-500">{emptyText}</div>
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
                  onMouseEnter={() => {
                    if (!opt.disabled) setHighlightedIndex(idx);
                  }}
                  onClick={() => {
                    if (opt.disabled) return;
                    onChange(opt.value);
                    setOpen(false);
                  }}
                  className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-sm transition ${
                    opt.disabled
                      ? "cursor-not-allowed opacity-45"
                      : isSelected
                        ? "bg-emerald-500/15 text-emerald-200"
                        : isHighlighted
                          ? "bg-zinc-800 text-zinc-100"
                          : "text-zinc-200 hover:bg-zinc-800/80"
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="truncate font-medium">{opt.label}</span>
                    {opt.sublabel && (
                      <span className="shrink-0 font-mono text-xs text-zinc-400">
                        {opt.sublabel}
                      </span>
                    )}
                    {opt.badge && (
                      <span className="shrink-0 rounded border border-zinc-700 bg-zinc-800/90 px-1.5 py-0.5 text-[10px] font-medium text-zinc-400">
                        {opt.badge}
                      </span>
                    )}
                  </span>
                  {isSelected && <Check className="h-4 w-4 shrink-0 text-emerald-400" />}
                </button>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}

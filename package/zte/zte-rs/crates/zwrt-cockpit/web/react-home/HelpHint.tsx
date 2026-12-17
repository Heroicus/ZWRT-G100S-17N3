// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useRef, useState, type ReactNode } from 'react';

type OpenFrom = 'hover' | 'focus' | 'press' | null;

export function HelpHint({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  const anchor = useRef<HTMLButtonElement>(null);
  const floating = useRef<HTMLSpanElement>(null);
  const container = useRef<HTMLSpanElement>(null);
  const [source, setSource] = useState<OpenFrom>(null);
  const open = source !== null;

  function close() {
    if (floating.current) floating.current.style.visibility = 'hidden';
    setSource(null);
  }

  useEffect(() => {
    if (!open) return;
    const button = anchor.current;
    const tooltip = floating.current;
    if (!button || !tooltip) return;

    function place() {
      if (!button || !tooltip) return;
      const edge = 8;
      const { clientWidth: width, clientHeight: height } = document.documentElement;
      const bar = button.getBoundingClientRect();
      if (bar.bottom <= 0 || bar.top >= height) {
        close();
        return;
      }
      const size = Math.min(292, width - edge * 2);
      const left = Math.max(edge, Math.min(bar.left, width - edge - size));
      tooltip.style.width = size + 'px';
      tooltip.style.maxHeight = 'none';
      const below = Math.max(1, height - edge - bar.bottom);
      const above = Math.max(1, bar.top - edge);
      const want = tooltip.getBoundingClientRect().height;
      const down = want <= below || below >= above;
      // Touch the trigger so the pointer can enter the tooltip without losing hover.
      tooltip.style.left = left + 'px';
      tooltip.style.maxHeight = (down ? below : above) + 'px';
      tooltip.style.top = (down ? bar.bottom : Math.max(edge, bar.top - want)) + 'px';
      tooltip.style.visibility = 'visible';
    }
    function dismiss(event: PointerEvent) {
      if (event.target instanceof Node && !container.current?.contains(event.target)) close();
    }
    function escape(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        event.preventDefault();
        close();
      }
    }

    place();
    document.addEventListener('pointerdown', dismiss, true);
    document.addEventListener('keydown', escape);
    window.addEventListener('resize', place);
    document.addEventListener('scroll', place, true);
    return () => {
      tooltip.style.visibility = 'hidden';
      document.removeEventListener('pointerdown', dismiss, true);
      document.removeEventListener('keydown', escape);
      window.removeEventListener('resize', place);
      document.removeEventListener('scroll', place, true);
    };
  }, [open]);

  return <span ref={container} className="ferro-help-hint"
    onPointerEnter={(event) => {
      if (event.pointerType === 'mouse') setSource((was) => was ?? 'hover');
    }}
    onPointerLeave={(event) => {
      if (event.pointerType === 'mouse' && source === 'hover') close();
    }}>
    <button ref={anchor} type="button" className="ferro-help-hint__button" aria-label={label}
      aria-controls={id} aria-describedby={id} aria-expanded={open}
      onFocus={(event) => {
        if (event.currentTarget.matches(':focus-visible')) setSource('focus');
      }}
      onBlur={close}
      onClick={(event) => {
        if (source === 'press' || (event.detail === 0 && open)) close();
        else setSource('press');
      }}>
      <span aria-hidden="true">!</span>
    </button>
    <span ref={floating} id={id} role="tooltip" className="ferro-help-hint__text" hidden={!open}>{children}</span>
  </span>;
}

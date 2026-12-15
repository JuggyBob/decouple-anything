import { useEffect, useRef, useState } from 'react';

type LineKind = 'cmd' | 'ok' | 'meta';
interface Line { text: string; kind: LineKind; }

const LINES: Line[] = [
  {
    "text": "decouple-anything setup",
    "kind": "cmd"
  },
  {
    "text": "prerequisites validated · no network access",
    "kind": "ok"
  },
  {
    "text": "decouple-anything --format json analyze",
    "kind": "cmd"
  },
  {
    "text": "coupling graph produced from the monolith",
    "kind": "meta"
  },
  {
    "text": "decouple-anything --format json seams",
    "kind": "cmd"
  },
  {
    "text": "bounded-context seams listed for review",
    "kind": "meta"
  },
  {
    "text": "decouple-anything --format json plan",
    "kind": "cmd"
  },
  {
    "text": "staged decomposition plan ready to preview",
    "kind": "ok"
  },
  {
    "text": "decouple-anything --format json gate",
    "kind": "cmd"
  },
  {
    "text": "parity + performance gate evaluated, fail-closed",
    "kind": "ok"
  },
  {
    "text": "decouple-anything mcp",
    "kind": "cmd"
  },
  {
    "text": "16 MCP tools served over stdio JSON-RPC",
    "kind": "meta"
  }
];

export default function TerminalHero() {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [count, setCount] = useState(0);
  const [typed, setTyped] = useState('');
  const [reduced, setReduced] = useState(false);

  useEffect(() => {
    setReduced(window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }, []);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollLeft = scrollRef.current.scrollWidth;
    if (reduced) return;
    const line = LINES[count % LINES.length];
    if (!line) return;
    if (line.kind !== 'cmd') {
      const t = window.setTimeout(() => setCount(c => c + 1), 650);
      return () => window.clearTimeout(t);
    }
    if (typed.length < line.text.length) {
      const t = window.setTimeout(() => setTyped(line.text.slice(0, typed.length + 1)), 26);
      return () => window.clearTimeout(t);
    }
    const t = window.setTimeout(() => { setTyped(''); setCount(c => c + 1); }, 500);
    return () => window.clearTimeout(t);
  }, [count, typed, reduced]);

  const shown = reduced ? LINES : LINES.slice(0, count % LINES.length);
  const current = reduced ? undefined : LINES[count % LINES.length];

  return (
    <div className="rounded-2xl border border-white/10 bg-panel/90 shadow-[0_40px_120px_-30px_rgba(var(--app-rgb),0.35)] overflow-hidden">
      <div className="flex items-center gap-2 px-4 py-3 border-b border-white/5 bg-white/[0.02] min-w-0">
        <span className="h-3 w-3 rounded-full bg-[#ff5f57] shrink-0" />
        <span className="h-3 w-3 rounded-full bg-[#febc2e] shrink-0" />
        <span className="h-3 w-3 rounded-full bg-[#28c840] shrink-0" />
        <span className="ml-3 font-mono text-xs text-fog truncate">decouple-anything — zsh</span>
      </div>
      <div ref={scrollRef} className="p-4 sm:p-6 font-mono text-[12px] sm:text-sm leading-6 sm:leading-7 min-h-[300px] sm:min-h-[340px] overflow-x-auto">
        {shown.map((l, i) => (
          <div key={i} className={(l.kind === 'cmd' ? 'text-cream' : l.kind === 'ok' ? 'text-emerald-400' : 'text-fog') + ' whitespace-nowrap'}>
            {l.kind === 'cmd' ? <span className="text-app-soft">$ </span> : <span className="opacity-60">→ </span>}
            {l.text}
          </div>
        ))}
        {current && current.kind === 'cmd' && (
          <div className="text-cream whitespace-nowrap"><span className="text-app-soft">$ </span>{typed}<span className="cursor-blink text-app-soft">▍</span></div>
        )}
      </div>
    </div>
  );
}

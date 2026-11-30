// Same SVG paths as the Figma icon components (Components page).
const P: Record<string, string> = {
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z|M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 0 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 0 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 0 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 0 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
  run: "M7 5l12 7-12 7z",
  continue: "M5 5v14|M9 5l11 7-11 7z",
  "step-over": "M4 15a8 8 0 0 1 15-4|M19 5v6h-6|M12 17.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z",
  "step-into": "M12 4v11|M7 10l5 5 5-5|M12 18.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z",
  "step-out": "M12 15V4|M7 9l5-5 5 5|M12 18.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z",
  stepi: "M4 7h11M4 12h7M4 17h11|M17 9l3 3-3 3",
  interrupt: "M8 5v14M16 5v14",
  restart: "M4 12a8 8 0 1 0 3-6.2|M4 4v5h5",
  search: "M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12z|M20 20l-4.5-4.5",
  theme: "M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z",
  plug: "M9 3v5M15 3v5|M6 8h12v3a6 6 0 0 1-12 0z|M12 17v4",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  close: "M6 6l12 12M18 6L6 18",
  zoom: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  windows: "M4 5h11v9H4z|M9 10h11v9H9z",
  minimize: "M6 17h12",
  tile: "M4 4h7v7H4z|M13 4h7v7h-7z|M4 13h7v7H4z|M13 13h7v7h-7z",
};

export function Icon({ name, size = 16 }: { name: keyof typeof P | string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {(P[name] ?? "").split("|").map((d, i) => <path key={i} d={d} />)}
    </svg>
  );
}

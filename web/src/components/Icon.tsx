import type { CSSProperties } from 'react';

const PATHS: Record<string, string[]> = {
  overview: ['M4 4h7v7H4z', 'M13 4h7v4h-7z', 'M13 10h7v10h-7z', 'M4 13h7v7H4z'],
  projects: ['M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  tasks: ['M12 2v4', 'M12 18v4', 'M4.9 4.9l2.8 2.8', 'M16.3 16.3l2.8 2.8', 'M2 12h4', 'M18 12h4', 'M4.9 19.1l2.8-2.8', 'M16.3 7.7l2.8-2.8', 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z'],
  findings: ['M12 3l8 4v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V7z', 'M9 12l2 2 4-4'],
  reports: ['M6 3h9l4 4v14H6z', 'M14 3v5h5', 'M9 13h7', 'M9 17h7'],
  approvals: ['M9 11l3 3 8-8', 'M20 12v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h9'],
  providers: ['M9 2v6', 'M15 2v6', 'M7 8h10v4a5 5 0 0 1-10 0z', 'M12 17v5'],
  settings: ['M4 6h10', 'M18 6h2', 'M4 12h2', 'M10 12h10', 'M4 18h8', 'M16 18h4', 'M14 4v4', 'M6 10v4', 'M12 16v4'],
  audit: ['M8 6h13', 'M8 12h13', 'M8 18h13', 'M3 6h.01', 'M3 12h.01', 'M3 18h.01'],
  plus: ['M12 5v14', 'M5 12h14'],
  play: ['M7 4l13 8-13 8z'],
  pause: ['M8 5v14', 'M16 5v14'],
  rotate: ['M3 12a9 9 0 0 1 15.5-6.3L21 8', 'M21 3v5h-5', 'M21 12a9 9 0 0 1-15.5 6.3L3 16', 'M3 21v-5h5'],
  stop: ['M6 6h12v12H6z'],
  x: ['M6 6l12 12', 'M18 6L6 18'],
  trash: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13', 'M10 11v6', 'M14 11v6'],
  refresh: ['M21 12a9 9 0 0 1-15.5 6.3L3 16', 'M3 21v-5h5', 'M3 12a9 9 0 0 1 15.5-6.3L21 8', 'M21 3v5h-5'],
  search: ['M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z', 'M21 21l-5-5'],
  chevronRight: ['M9 6l6 6-6 6'],
  chevronDown: ['M6 9l6 6 6-6'],
  external: ['M14 4h6v6', 'M20 4l-9 9', 'M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5'],
  download: ['M12 4v11', 'M7 11l5 5 5-5', 'M5 20h14'],
  copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
  alert: ['M12 3l10 18H2z', 'M12 9v5', 'M12 17h.01'],
  check: ['M5 12l5 5 9-10'],
  clock: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M12 7v5l3 2'],
  terminal: ['M4 6h16v12H4z', 'M8 10l2 2-2 2', 'M13 14h3'],
  menu: ['M4 7h16', 'M4 12h16', 'M4 17h16'],
  arrowLeft: ['M19 12H5', 'M11 6l-6 6 6 6'],
  arrowRight: ['M5 12h14', 'M13 6l6 6-6 6'],
  shield: ['M12 3l8 4v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V7z'],
  bug: ['M8 7h8v8a4 4 0 0 1-8 0z', 'M9 7a3 3 0 0 1 6 0', 'M4 11h4', 'M16 11h4', 'M5 17l3-2', 'M19 17l-3-2', 'M6 5l2 2', 'M18 5l-2 2'],
  file: ['M6 3h9l4 4v14H6z', 'M14 3v5h5'],
  activity: ['M3 12h4l3-8 4 16 3-8h4'],
  key: ['M14 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z', 'M10.5 13.5L3 21', 'M6 18l2 2', 'M3 21l1 1'],
  eye: ['M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z', 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z'],
  zap: ['M13 2L4 14h7l-1 8 9-12h-7z'],
  lock: ['M5 11h14v10H5z', 'M8 11V7a4 4 0 0 1 8 0v4'],
  target: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z', 'M12 11a1 1 0 1 0 0 2 1 1 0 0 0 0-2z'],
  filter: ['M3 5h18l-7 8v6l-4 2v-8z'],
  info: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M12 11v5', 'M12 8h.01'],
  edit: ['M4 20h4L19 9l-4-4L4 16z', 'M13.5 6.5l4 4'],
  link: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
  retest: ['M4 12a8 8 0 0 1 14-5l2 2', 'M20 4v5h-5', 'M20 12a8 8 0 0 1-14 5l-2-2', 'M4 20v-5h5'],
  cpu: ['M6 6h12v12H6z', 'M9 9h6v6H9z', 'M9 2v4', 'M15 2v4', 'M9 18v4', 'M15 18v4', 'M2 9h4', 'M2 15h4', 'M18 9h4', 'M18 15h4'],
  history: ['M3 12a9 9 0 1 0 3-6.7L3 8', 'M3 3v5h5', 'M12 7v5l3 2'],
  logout: ['M10 4H5v16h5', 'M14 8l4 4-4 4', 'M18 12H9'],
};

export type IconName = keyof typeof PATHS | string;

export function Icon({ name, size = 17, className, style }: { name: IconName; size?: number; className?: string; style?: CSSProperties }) {
  const paths = PATHS[name] ?? PATHS.info;
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className} style={style}>
      {paths.map((d, i) => (
        <path key={i} d={d} />
      ))}
    </svg>
  );
}

export function LogoMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="ph-logo-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#ffc24a" />
          <stop offset="1" stopColor="#f08a24" />
        </linearGradient>
      </defs>
      <path d="M32 7 53 15.5v16.2c0 13-8.8 21.3-21 25.3-12.2-4-21-12.3-21-25.3V15.5L32 7Z" fill="none" stroke="url(#ph-logo-g)" strokeWidth="3.4" strokeLinejoin="round" />
      <path d="M21.5 32.4c4.7-8.9 13.6-12 21.5-9.9-1.6 5-5.6 8.8-10.9 10 4.1 1.7 6.8 4.6 8.2 8.8-7.2.7-13.8-2.3-18.8-8.9Z" fill="url(#ph-logo-g)" />
      <circle cx="35.8" cy="29.4" r="1.8" fill="#0b121b" />
    </svg>
  );
}

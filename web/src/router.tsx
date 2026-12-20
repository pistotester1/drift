import { useEffect, useState, type AnchorHTMLAttributes, type MouseEvent } from 'react';

export interface RouteInfo {
  path: string;
  parts: string[];
  query: URLSearchParams;
  hash: string;
}

export function parseLocation(): RouteInfo {
  const raw = window.location.hash.replace(/^#/, '') || '/';
  const [pathPart, queryPart = ''] = raw.split('?');
  const path = pathPart.startsWith('/') ? pathPart : '/' + pathPart;
  return { path, parts: path.split('/').filter(Boolean), query: new URLSearchParams(queryPart), hash: raw };
}

export function navigate(to: string, opts: { replace?: boolean } = {}): void {
  const target = '#' + (to.startsWith('/') ? to : '/' + to);
  if (window.location.hash === target) return;
  if (opts.replace) {
    const url = window.location.pathname + window.location.search + target;
    window.history.replaceState(null, '', url);
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  } else {
    window.location.hash = target;
  }
}

export function useRoute(): RouteInfo {
  const [route, setRoute] = useState<RouteInfo>(() => parseLocation());
  useEffect(() => {
    const onChange = () => {
      setRoute(parseLocation());
      const main = document.querySelector('.main-scroll');
      if (main) main.scrollTo({ top: 0 });
    };
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return route;
}

interface LinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> {
  to: string;
}

export function Link({ to, children, onClick, ...rest }: LinkProps) {
  const handle = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
  };
  return (
    <a href={'#' + (to.startsWith('/') ? to : '/' + to)} onClick={handle} {...rest}>
      {children}
    </a>
  );
}

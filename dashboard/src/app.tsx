import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { ApiError, errorMessage, health, signIn } from './api.ts';
import type { Session } from './api.ts';
import { ActiveSessions, AuditLogs, SessionReplay } from './operations.tsx';
import type { AuthorizedRequest } from './operations.tsx';

const pages = [
  { id: 'overview', label: 'Overview' },
  { id: 'sessions', label: 'Active sessions' },
  { id: 'audit', label: 'Audit logs' },
  { id: 'replay', label: 'Session replay' },
] as const;

function currentPage() {
  return pages.find(({ id }) => location.hash === '#' + id) ?? pages[0];
}

function Login({ onLogin, notice }: { onLogin: (session: Session) => void; notice: string }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const inFlight = useRef<AbortController | null>(null);

  useEffect(() => () => inFlight.current?.abort(), []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || !window.isSecureContext) return;

    const form = event.currentTarget;
    const data = new FormData(form);
    const username = String(data.get('username'));
    const password = String(data.get('password'));
    const totp = String(data.get('totp'));
    form.reset();
    const usernameInput = form.elements.namedItem('username');
    if (usernameInput instanceof HTMLInputElement) usernameInput.value = username;

    const controller = new AbortController();
    inFlight.current = controller;
    setBusy(true);
    setError('');
    try {
      const session = await signIn({ username, password, totp }, controller.signal);
      if (!controller.signal.aborted) onLogin(session);
    } catch (error) {
      if (!controller.signal.aborted) setError(errorMessage(error, true));
    } finally {
      inFlight.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <main className="login-layout">
      <section className="login-intro" aria-label="Gateway">
        <div className="brand"><span className="brand-mark" aria-hidden="true">G</span> Gateway</div>
        <h1>Administrative<br />access gateway</h1>
        <p>Sign in to review gateway activity.</p>
      </section>
      <section className="login-form" aria-labelledby="login-title">
        <h2 id="login-title">Sign in</h2>
        <p>Use your directory account and authenticator code.</p>
        {!window.isSecureContext && <p role="alert" className="message error">Open the dashboard over HTTPS to sign in.</p>}
        {error && <p role="alert" className="message error">{error}</p>}
        {!error && notice && <p role="status" className="message">{notice}</p>}
        <form method="post" autoComplete="on" onSubmit={submit}>
          <fieldset disabled={busy || !window.isSecureContext}>
            <label htmlFor="username">Username</label>
            <input id="username" name="username" autoComplete="username" autoCapitalize="none"
              spellCheck={false} pattern="[a-z0-9_][a-z0-9_.\-]{0,31}" maxLength={32} required />
            <label htmlFor="password">Password</label>
            <input id="password" name="password" type="password" autoComplete="current-password" maxLength={1024} required />
            <label htmlFor="totp">Authenticator code</label>
            <input id="totp" name="totp" autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}"
              maxLength={6} aria-describedby="totp-hint" required />
            <p id="totp-hint" className="hint">Enter the six-digit TOTP code.</p>
            <button className="button primary" type="submit">{busy ? 'Signing in…' : 'Sign in'}</button>
          </fieldset>
        </form>
      </section>
    </main>
  );
}

function Overview({ session }: { session: Session }) {
  const [healthStatus, setHealthStatus] = useState<'Checking' | 'Responding' | 'Unavailable'>('Checking');
  const [check, setCheck] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    void health(controller.signal).then(
      () => { if (!controller.signal.aborted) setHealthStatus('Responding'); },
      () => { if (!controller.signal.aborted) setHealthStatus('Unavailable'); },
    );
    return () => controller.abort();
  }, [check]);

  const account = session.account;
  return (
    <div className="overview-grid">
      <section className="card">
        <h2>Your account</h2>
        <dl className="details">
          {account.fullName && <div><dt>Name</dt><dd>{account.fullName}</dd></div>}
          <div><dt>Username</dt><dd>{account.username}</dd></div>
          <div><dt>Roles</dt><dd>{account.roles.length ? account.roles.join(', ') : 'No roles assigned'}</dd></div>
          <div><dt>Multi-factor authentication</dt><dd>Verified with TOTP</dd></div>
          <div><dt>Sign-in expires</dt><dd><time dateTime={new Date(session.expiresAt).toISOString()}>{new Date(session.expiresAt).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' })}</time></dd></div>
        </dl>
      </section>
      <section className="card">
        <div className="section-heading">
          <h2>API liveness</h2>
          <button className="button secondary" type="button" disabled={healthStatus === 'Checking'} onClick={() => {
            setHealthStatus('Checking');
            setCheck((value) => value + 1);
          }}>Check again</button>
        </div>
        <p role="status" className={'status ' + (healthStatus === 'Responding' ? 'positive' : '')}>{healthStatus}</p>
        <p className="hint">Checks whether the API process responds. Database, directory and SSH readiness are unchecked.</p>
      </section>
      {canReview(account.roles) && <section className="card activity-card">
        <h2>Gateway activity</h2>
        <ul className="activity">
          {[
            { label: 'Active sessions', id: 'sessions' },
            { label: 'Audit logs', id: 'audit' },
            { label: 'Session replay', id: 'replay' },
            { label: 'Session termination', id: 'sessions' },
          ].filter(({ label }) => label !== 'Session termination' || account.roles.includes('senior'))
            .map(({ label, id }) => (
            <li key={label}><a href={'#' + id}>{label}</a></li>
          ))}
          <li>Command auditing <span>Unavailable</span></li>
        </ul>
      </section>}
    </div>
  );
}

function canReview(roles: string[]) {
  return roles.includes('senior') || roles.includes('auditor');
}

export function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [notice, setNotice] = useState('');
  const [page, setPage] = useState(currentPage);

  useEffect(() => {
    const followHash = () => setPage(currentPage());
    window.addEventListener('hashchange', followHash);
    return () => window.removeEventListener('hashchange', followHash);
  }, []);

  const clearSession = useCallback((expected: Session, message: string) => {
    setSession((current) => current === expected ? null : current);
    setNotice(message);
  }, []);

  useEffect(() => {
    if (!session) return;
    const expire = () => {
      if (Date.now() >= session.expiresAt) clearSession(session, 'Your sign-in has expired.');
    };
    const timer = window.setTimeout(expire, Math.max(0, session.expiresAt - Date.now()));
    window.addEventListener('focus', expire);
    document.addEventListener('visibilitychange', expire);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('focus', expire);
      document.removeEventListener('visibilitychange', expire);
    };
  }, [session, clearSession]);

  const request: AuthorizedRequest = useCallback(async (load, signal) => {
    if (!session) throw new ApiError(401);
    try {
      if (Date.now() >= session.expiresAt) throw new ApiError(401);
      return await load(session.token, signal);
    } catch (error) {
      if (!signal.aborted && error instanceof ApiError && error.status === 401) {
        clearSession(session, 'Your sign-in has expired or is no longer valid.');
      }
      throw error;
    }
  }, [session, clearSession]);

  if (!session) {
    return <Login notice={notice} onLogin={(value) => { setNotice(''); setSession(value); }} />;
  }

  const allowed = canReview(session.account.roles);
  const canTerminate = session.account.roles.includes('senior');

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark" aria-hidden="true">G</span> Gateway</div>
        <nav aria-label="Dashboard">
          {pages.filter(({ id }) => id === 'overview' || allowed).map(({ id, label }) => (
            <a key={id} href={'#' + id} aria-current={page.id === id ? 'page' : undefined}>{label}</a>
          ))}
        </nav>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <span className="signed-in" title={session.account.username}>{session.account.username}</span>
          <button className="button secondary" type="button" onClick={() => clearSession(session, 'You signed out.')}>Sign out</button>
        </header>
        <main className="content">
          <h1>{page.label}</h1>
          {page.id === 'overview' && <Overview session={session} />}
          {page.id !== 'overview' && !allowed && <p className="message">Your account does not have access to this view.</p>}
          {page.id === 'sessions' && allowed && <ActiveSessions request={request} canTerminate={canTerminate} />}
          {page.id === 'audit' && allowed && <AuditLogs request={request} />}
          {page.id === 'replay' && allowed && <SessionReplay request={request} />}
        </main>
      </div>
    </div>
  );
}

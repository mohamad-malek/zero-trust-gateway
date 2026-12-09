import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { ApiError, errorMessage, phase3Api, profile } from './api.ts';
import { SESSION_ID } from './contracts.ts';
import type { AuditEvent, Page, Recording, SessionView, TerminateResponse } from './contracts.ts';

type Loader<T> = (token: string, signal: AbortSignal) => Promise<T>;
type PageLoader<T> = (token: string, cursor: string | null, signal: AbortSignal) => Promise<Page<T>>;
export type AuthorizedRequest = <T>(load: Loader<T>, signal: AbortSignal) => Promise<T>;

type Result<T> = { kind: 'loading' } | { kind: 'success'; value: T } | { kind: 'error'; error: unknown };

function useResult<T>(request: AuthorizedRequest, load: Loader<T>): Result<T> {
  const [result, setResult] = useState<Result<T>>({ kind: 'loading' });

  useEffect(() => {
    const controller = new AbortController();
    setResult({ kind: 'loading' });
    void request(load, controller.signal).then(
      (value) => { if (!controller.signal.aborted) setResult({ kind: 'success', value }); },
      (error: unknown) => { if (!controller.signal.aborted) setResult({ kind: 'error', error }); },
    );
    return () => controller.abort();
  }, [request, load]);

  return result;
}

function PagedResults<T>({ request, load, cursor, previous, next, empty, render }: {
  request: AuthorizedRequest;
  load: PageLoader<T>;
  cursor: string | null;
  previous?: () => void;
  next: (cursor: string) => void;
  empty: string;
  render: (items: T[]) => ReactNode;
}) {
  // This component is keyed by the parent for every page or refresh.
  const loadPage = useCallback<Loader<Page<T>>>((token, signal) => load(token, cursor, signal), [load, cursor]);
  const result = useResult(request, loadPage);
  if (result.kind === 'loading') return <p role="status">Loading…</p>;
  if (result.kind === 'error') return <p role="alert" className="message error">{errorMessage(result.error)}</p>;

  const { items, nextCursor } = result.value;
  return (
    <>
      {items.length ? render(items) : <p className="message">{empty}</p>}
      {(previous || nextCursor) && (
        <div className="pagination" aria-label="Pagination">
          <button className="button secondary" type="button" disabled={!previous} onClick={previous}>Previous page</button>
          <button className="button secondary" type="button" disabled={!nextCursor}
            onClick={() => { if (nextCursor) next(nextCursor); }}>Next page</button>
        </div>
      )}
    </>
  );
}

function PagedPanel<T>({ request, load, empty, render }: {
  request: AuthorizedRequest;
  load: PageLoader<T>;
  empty: string;
  render: (items: T[], refresh: () => void) => ReactNode;
}) {
  const [cursors, setCursors] = useState<string[]>([]);
  const [revision, setRevision] = useState(0);
  const refresh = () => {
    setCursors([]);
    setRevision((n) => n + 1);
  };

  return (
    <>
      <div className="table-actions"><button className="button secondary" type="button" onClick={refresh}>Refresh</button></div>
      <PagedResults key={revision + ':' + cursors.length} request={request} load={load}
        cursor={cursors.at(-1) ?? null}
        next={(cursor) => setCursors((items) => [...items, cursor])}
        previous={cursors.length ? () => setCursors((items) => items.slice(0, -1)) : undefined}
        empty={empty} render={(items) => render(items, refresh)} />
    </>
  );
}

const dateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium', timeStyle: 'short',
});

function Timestamp({ value }: { value: string }) {
  return <time dateTime={value}>{dateFormat.format(new Date(value))}</time>;
}

function Termination({ session, request, onRefresh, onDismiss, onKilled }: {
  session: SessionView;
  request: AuthorizedRequest;
  onRefresh: () => void;
  onDismiss: () => void;
  onKilled: (receipt: TerminateResponse) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const inFlight = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [reason, setReason] = useState('');
  const [unconfirmed, setUnconfirmed] = useState(false);
  const [current, setCurrent] = useState<SessionView | null>(session);
  const [canRetryReceipt, setCanRetryReceipt] = useState(false);
  const canSubmit = current?.canTerminate || (unconfirmed && canRetryReceipt);

  useEffect(() => {
    dialog.current?.showModal();
    return () => inFlight.current?.abort();
  }, []);

  async function refresh(signal: AbortSignal) {
    setCurrent(null);
    setCanRetryReceipt(false);
    onRefresh();
    try {
      const detail = await request((token, signal) => phase3Api.session(token, session.id, signal), signal);
      const acknowledged = detail.status === 'KILLED' && detail.terminateRequested &&
        detail.endReason === 'termination_acknowledged';
      const canRetry = acknowledged && (await request(profile, signal)).roles.includes('senior');
      if (!signal.aborted) {
        setCurrent(detail);
        setCanRetryReceipt(canRetry);
      }
    } catch (error) {
      if (!signal.aborted) setMessage('Session status could not be refreshed. ' + errorMessage(error));
    }
  }

  async function run(action: (signal: AbortSignal) => Promise<void>) {
    if (inFlight.current) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setBusy(true);
    try {
      await action(controller.signal);
    } finally {
      inFlight.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function terminate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canSubmit) return;
    const submitted = reason.trim();
    if (!submitted || [...submitted].length > 200 || /[\u0000-\u001f\u007f\u2028\u2029]/u.test(submitted)) {
      setMessage('Enter a reason of 1–200 characters on one line.');
      return;
    }

    void run(async (signal) => {
      setMessage('');
      try {
        const result = await request(
          (token, signal) => phase3Api.terminate(token, session.id, { reason: submitted }, signal), signal,
        );
        if (!signal.aborted) onKilled(result);
      } catch (error) {
        if (signal.aborted) return;
        if (error instanceof ApiError && error.status === 409) {
          setUnconfirmed(false);
          setMessage('The session already ended. A termination receipt was not issued.');
          await refresh(signal);
        } else if (error instanceof ApiError && error.status < 500) {
          setMessage(errorMessage(error));
          if (error.status === 403 || error.status === 404) {
            setCurrent(null);
            setCanRetryReceipt(false);
            onRefresh();
          }
        } else {
          setUnconfirmed(true);
          setReason(submitted);
          setMessage('Termination is unconfirmed. Review the refreshed session status before retrying.');
          await refresh(signal);
        }
      }
    });
  }

  return (
    <dialog ref={dialog} aria-labelledby="terminate-title" onCancel={(event) => {
      event.preventDefault();
      if (!inFlight.current) onDismiss();
    }}>
      <h2 id="terminate-title">Terminate session?</h2>
      <p>This requests disconnection of <strong>{session.user.username}</strong> from <strong>{session.server.hostname}</strong>.</p>
      <p className="identifier">{session.id}</p>
      <form method="post" onSubmit={terminate}>
        <label htmlFor="terminate-reason">Reason</label>
        <input id="terminate-reason" name="reason" required maxLength={400} disabled={busy || unconfirmed}
          value={reason} onChange={(event) => setReason(event.currentTarget.value)} />
        {message && <p role="alert" className="message error">{message}</p>}
        {current && message && <p>Session status: {current.status}{current.terminateRequested && current.status === 'LIVE' ? ' · termination requested' : ''}</p>}
        <div className="dialog-actions">
          <button className="button secondary" type="button" onClick={onDismiss} disabled={busy}>Close</button>
          {unconfirmed && !current && <button className="button secondary" type="button" disabled={busy}
            onClick={() => void run(refresh)}>Refresh status</button>}
          <button className="button danger" type="submit" disabled={busy || !canSubmit}>
            {busy ? 'Checking termination…' : unconfirmed ? 'Retry termination' : 'Terminate session'}
          </button>
        </div>
      </form>
    </dialog>
  );
}

export function ActiveSessions({ request, canTerminate }: { request: AuthorizedRequest; canTerminate: boolean }) {
  const [target, setTarget] = useState<{ session: SessionView; refresh: () => void } | null>(null);
  const [receipt, setReceipt] = useState<TerminateResponse | null>(null);

  return (
    <section className="card" aria-label="Active session list">
      <p className="hint">Command auditing is unavailable.</p>
      {receipt && <div role="status" className="message">
        <p>Session <span className="identifier">{receipt.sessionId}</span> was terminated at <Timestamp value={receipt.endedAt} />. Certificate revocation was confirmed.</p>
        <p>Requested by {receipt.requestedBy}. Reason: {receipt.reason}</p>
      </div>}
      <PagedPanel request={request} load={phase3Api.sessions} empty="No active sessions are visible to your account."
        render={(items, refresh) => (
          <div className="table-scroll" tabIndex={0} role="region" aria-label="Active sessions table">
            <table>
              <thead><tr><th scope="col">Session</th><th scope="col">User</th><th scope="col">Target</th><th scope="col">Started</th><th scope="col">Expires</th><th scope="col">Status</th>{canTerminate && <th scope="col">Actions</th>}</tr></thead>
              <tbody>{items.map((session) => (
                <tr key={session.id}>
                  <td className="identifier">{session.id}</td><td>{session.user.username}</td><td>{session.server.hostname}</td>
                  <td><Timestamp value={session.startedAt} /></td><td><Timestamp value={session.expiresAt} /></td>
                  <td>{session.status}{session.heartbeatStale && <div className="hint">Heartbeat stale</div>}
                    {session.terminateRequested && <div className="hint">Termination requested</div>}</td>
                  {canTerminate && <td><button className="button secondary" type="button"
                    disabled={!session.canTerminate}
                    aria-label={'Terminate session ' + session.id}
                    onClick={() => { setReceipt(null); setTarget({ session, refresh }); }}>Terminate</button></td>}
                </tr>
              ))}</tbody>
            </table>
          </div>
        )} />
      {target && <Termination session={target.session} request={request} onRefresh={target.refresh}
        onDismiss={() => setTarget(null)}
        onKilled={(result) => {
          setReceipt(result);
          target.refresh();
          setTarget(null);
        }} />}
    </section>
  );
}

function AuditIntegrity({ request }: { request: AuthorizedRequest }) {
  const result = useResult(request, phase3Api.verifyAudit);
  if (result.kind === 'loading') return <p role="status">Verifying audit integrity…</p>;
  if (result.kind === 'error') return <p role="alert" className="message error">{errorMessage(result.error)}</p>;
  const { valid, checkedEntries, firstInvalidId } = result.value;
  return <p role={valid ? 'status' : 'alert'} className={'message' + (valid ? '' : ' error')}>
    {valid ? 'Audit integrity verified.' : 'Audit integrity check failed.'} Checked {checkedEntries} entries.
    {firstInvalidId !== null && <> First invalid entry: <span className="identifier">{firstInvalidId}</span>.</>}
  </p>;
}

export function AuditLogs({ request }: { request: AuthorizedRequest }) {
  const [verification, setVerification] = useState(0);

  return (
    <section className="card" aria-label="Audit event list">
      <button className="button secondary" type="button"
        onClick={() => setVerification((value) => value + 1)}>Verify audit integrity</button>
      {verification > 0 && <AuditIntegrity key={verification} request={request} />}
      <PagedPanel<AuditEvent> request={request} load={phase3Api.audit} empty="No audit events are visible to your account."
        render={(items) => (
          <div className="table-scroll" tabIndex={0} role="region" aria-label="Audit logs table">
            <table>
              <thead><tr><th scope="col">Time</th><th scope="col">Action</th><th scope="col">Actor</th><th scope="col">Target</th><th scope="col">Session</th></tr></thead>
              <tbody>{items.map((event) => (
                <tr key={event.id}>
                  <td><Timestamp value={event.timestamp} /></td><td>{event.action}</td>
                  <td>{event.actor?.username ?? event.actor?.id ?? '—'}</td><td>{event.target ?? '—'}</td>
                  <td className="identifier">{event.sessionId ?? '—'}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )} />
    </section>
  );
}

function formatTime(milliseconds: number) {
  const seconds = Math.floor(milliseconds / 1000);
  return Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
}

function Playback({ recording }: { recording: Recording }) {
  const [position, setPosition] = useState(0);
  const [playing, setPlaying] = useState(false);
  const playhead = useRef(0);
  const duration = recording.durationMs;

  useEffect(() => {
    if (!playing) return;
    const origin = performance.now() - playhead.current;
    const timer = window.setInterval(() => {
      playhead.current = Math.min(Math.floor(performance.now() - origin), duration);
      setPosition(playhead.current);
      if (playhead.current >= duration) setPlaying(false);
    }, 100);
    return () => window.clearInterval(timer);
  }, [duration, playing]);

  const firstHidden = recording.frames.findIndex((frame) => frame.t > position);
  const visibleCount = firstHidden === -1 ? recording.frames.length : firstHidden;
  const transcript = useMemo(
    () => recording.frames.slice(0, visibleCount).map((frame) => frame.data).join(''),
    [recording.frames, visibleCount],
  );

  return (
    <div className="playback">
      <h2>Recorded output</h2>
      <p className="identifier">{recording.sessionId}</p>
      <p className="hint">Recording integrity verified.</p>
      {recording.truncatedAtSource && <p className="message">The gateway recorded only part of this session.</p>}
      {recording.truncatedForPlayback && <p className="message">The API returned only part of the recording for playback.</p>}
      <div className="playback-controls">
        <button className="button secondary" type="button" disabled={!duration} onClick={() => {
          if (!playing && position >= duration) {
            playhead.current = 0;
            setPosition(0);
          }
          setPlaying(!playing);
        }}>{playing ? 'Pause' : 'Play'}</button>
        <input type="range" aria-label="Playback position" aria-valuetext={formatTime(position)}
          min={0} max={duration} value={position} disabled={!duration}
          onChange={(event) => {
            setPlaying(false);
            playhead.current = event.currentTarget.valueAsNumber;
            setPosition(playhead.current);
          }} />
        <span>{formatTime(position)} / {formatTime(duration)}</span>
      </div>
      {recording.frames.length ? <pre className="transcript" tabIndex={0} aria-label="Session recording output">{transcript}</pre>
        : <p className="message">This recording has no output.</p>}
    </div>
  );
}

function RecordingResult({ request, id }: { request: AuthorizedRequest; id: string }) {
  const load = useCallback<Loader<Recording | null>>(async (token, signal) => {
    const session = await phase3Api.session(token, id, signal);
    return session.recording.available ? phase3Api.recording(token, id, signal) : null;
  }, [id]);
  const result = useResult(request, load);
  if (result.kind === 'loading') return <p role="status">Loading recording…</p>;
  if (result.kind === 'error') {
    const error = result.error;
    const message = error instanceof ApiError && error.status === 409
      ? error.recordingIntegrityFailed ? 'Recording integrity check failed.' : 'Recording not available.'
      : errorMessage(error);
    return <p role="alert" className="message error">{message}</p>;
  }
  if (result.value === null) return <p className="message">Recording not available.</p>;
  return <Playback recording={result.value} />;
}

export function SessionReplay({ request }: { request: AuthorizedRequest }) {
  const [lookup, setLookup] = useState<{ id: string; attempt: number } | null>(null);
  const [invalid, setInvalid] = useState(false);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const id = String(new FormData(event.currentTarget).get('sessionId')).trim().toLowerCase();
    setInvalid(!SESSION_ID.test(id));
    setLookup((previous) => SESSION_ID.test(id) ? { id, attempt: (previous?.attempt ?? 0) + 1 } : null);
  }

  return (
    <section className="card" aria-label="Recording lookup and player">
      <form method="post" onSubmit={submit}>
        <fieldset>
          <label htmlFor="session-id">Session ID</label>
          <div className="inline-form">
            <input id="session-id" name="sessionId" maxLength={36} required autoCapitalize="none" spellCheck={false} />
            <button className="button primary" type="submit">Load recording</button>
          </div>
        </fieldset>
      </form>
      {invalid && <p role="alert" className="message error">Enter a valid session ID.</p>}
      {lookup && <RecordingResult key={lookup.id + ':' + lookup.attempt} request={request} id={lookup.id} />}
    </section>
  );
}

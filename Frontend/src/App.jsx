import React, { useEffect, useMemo, useRef, useState } from 'react'
import axios from 'axios'
import {
  Activity, AlertCircle, AlertOctagon, AlertTriangle, ArrowRight, ArrowUpRight,
  Bot, Check, CheckCircle2, ChevronRight, Clock3, Code, Copy, Download, ExternalLink,
  Eye, EyeOff, FileText, Globe2, History, Info, LayoutDashboard, Layers, Link2,
  ListChecks, LoaderCircle, LockKeyhole, LogOut, Menu, MessageSquare, Monitor, MousePointerClick,
  Pause, Play, Plus, RefreshCw, RotateCcw, Search, Send, Settings, ShieldAlert, ShieldCheck,
  Sparkles, Square, Table, Terminal, Trash2, User, UserPlus, X, Zap
} from 'lucide-react'

const API_BASE = (
  import.meta.env.VITE_AUTOMATION_API_URL ||
  import.meta.env.VITE_API_BASE_URL ||
  import.meta.env.VITE_BACKEND_URL ||
  (typeof window !== 'undefined' && ['localhost', '127.0.0.1'].includes(window.location.hostname)
    ? `http://${window.location.hostname}:8000`
    : '')
).trim().replace(/\/$/, '')
axios.defaults.withCredentials = true
const RECORDS_PREFIX = 'jarvis-records-v2:'
const LOGS_PREFIX = 'jarvis-activity-v2:'
const APPROVALS_PREFIX = 'jarvis-approvals-v2:'
const ACTIVE_TASK_KEY = 'jarvis-active-task-v2'

const BLOCKED_DOMAINS = [
  { domain: 'pornhub.com', category: 'adult-content' },
  { domain: 'pornhub.org', category: 'adult-content' },
  { domain: 'xvideos.com', category: 'adult-content' },
  { domain: 'xnxx.com', category: 'adult-content' },
  { domain: 'xhamster.com', category: 'adult-content' },
  { domain: 'redtube.com', category: 'adult-content' },
  { domain: 'youporn.com', category: 'adult-content' },
  { domain: 'tube8.com', category: 'adult-content' },
  { domain: 'spankbang.com', category: 'adult-content' },
  { domain: 'fitgirl-repacks.site', category: 'piracy-or-cracked-software' },
  { domain: 'dodi-repacks.site', category: 'piracy-or-cracked-software' },
  { domain: 'dodi-repacks.download', category: 'piracy-or-cracked-software' },
  { domain: '1337x.to', category: 'piracy-or-cracked-software' },
  { domain: 'thepiratebay.org', category: 'piracy-or-cracked-software' },
  { domain: 'torrentgalaxy.to', category: 'piracy-or-cracked-software' },
  { domain: 'skidrowreloaded.com', category: 'piracy-or-cracked-software' },
  { domain: 'steamunlocked.net', category: 'piracy-or-cracked-software' },
]

const examples = [
  'Search for "Playwright automation" on this website and summarize the top results.',
  'Extract the main pricing plans and features shown on this page.',
  'Find the latest PDF document or report on this site and download it.',
  'Open my university portal and check my attendance for this semester.',
  'Fill out the contact or registration form, and ask me before submitting.'
]

const isoNow = () => new Date().toISOString()
const makeId = () => `JV-${Date.now().toString().slice(-7)}`
const formatDate = value => {
  try {
    return new Intl.DateTimeFormat('en-IN', {
      day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit'
    }).format(new Date(value))
  } catch { return String(value || '') }
}

const hostOf = value => {
  try { return new URL(value).host } catch { return value || '—' }
}

const cleanUrl = value => {
  try {
    const parsed = new URL(String(value).trim())
    parsed.username = ''
    parsed.password = ''
    return parsed.href
  } catch { return value || '#' }
}

const safeUrlForRecords = value => {
  try {
    const parsed = new URL(String(value).trim())
    parsed.username = ''
    parsed.password = ''
    for (const key of [...parsed.searchParams.keys()]) {
      if (/(token|password|passwd|secret|api.?key|access.?token|credential|access.?key)/i.test(key)) {
        parsed.searchParams.delete(key)
      }
    }
    parsed.hash = ''
    return parsed.href
  } catch { return value || '' }
}

const redactSecrets = (value, secrets = []) => {
  return secrets.filter(Boolean).reduce((text, secret) => text.split(String(secret)).join('[redacted]'), String(value ?? ''))
}

const recordsKey = email => `${RECORDS_PREFIX}${email.toLowerCase()}`
const logsKey = email => `${LOGS_PREFIX}${email.toLowerCase()}`
const approvalsKey = email => `${APPROVALS_PREFIX}${email.toLowerCase()}`

function readArray(key) {
  try { const parsed = JSON.parse(localStorage.getItem(key) || '[]'); return Array.isArray(parsed) ? parsed : [] }
  catch { return [] }
}
function saveArray(key, value) { localStorage.setItem(key, JSON.stringify(value)) }

function checkWebsiteSafety(rawUrl) {
  let parsed
  try { parsed = new URL(rawUrl.trim()) } catch { return { safe: false, reason: 'Enter a valid website URL starting with http:// or https://.' } }
  if (!['https:', 'http:'].includes(parsed.protocol)) return { safe: false, reason: 'Enter a valid web URL starting with http:// or https://.' }
  if (parsed.username || parsed.password) return { safe: false, reason: 'Do not place login credentials inside the website URL. Use the secure sign-in details option instead.' }
  const privateQueryKey = [...parsed.searchParams.keys()].find(key => /(token|password|passwd|secret|api.?key|access.?token|credential|access.?key)/i.test(key))
  if (privateQueryKey) return { safe: false, reason: 'This URL appears to contain a sign-in token or secret in its query string. Remove it and use the one-time sign-in details option instead.' }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
  const match = BLOCKED_DOMAINS.find(item => host === item.domain || host.endsWith(`.${item.domain}`))
  if (match) {
    const kind = match.category === 'adult-content' ? 'adult-content website' : 'piracy or cracked-software distribution website'
    return { safe: false, reason: `This destination is blocked by JARVIS's safety rules because it is identified as an ${kind}. Browser automation will not be started for this website.` }
  }
  return { safe: true, host: parsed.host, normalizedUrl: parsed.href }
}

function classifyInstruction(instruction) {
  const trimmed = instruction.trim()
  const text = trimmed.toLowerCase()
  const action = /\b(open|visit|navigate|browse|search|find|look up|check|read|extract|summari[sz]e|compare|download|upload|fill|complete|submit|send|post|pay|purchase|buy|book|order|cancel|delete|remove|edit|update|change|register|sign in|log in|sign out|export|print|select|review|verify|retrieve|fetch|collect|save|enroll|show|view|get|display|explain|list|tell|what|who|where|when|how)\b/i.test(text)
  const hasWords = trimmed.split(/\s+/).length >= 2 && trimmed.length >= 5
  if ((!action && !hasWords) || trimmed.length < 5) return { valid: false, sensitive: false, reason: 'Please describe what you would like the agent to do on the website in at least 5 characters.' }
  const sensitivePattern = /\b(submit|send|post|pay|payment|purchase|buy|book|order|cancel|delete|remove|edit|update|change|register|transfer|withdraw|confirm|finali[sz]e|place an order|make a payment)\b/i
  const sensitive = sensitivePattern.test(text)
  let category = 'Website navigation and information'
  if (/download|export|print/i.test(text)) category = 'Download or export'
  else if (/submit|upload|send|post|fill|complete/i.test(text)) category = 'Form or content submission'
  else if (/pay|payment|purchase|buy|book|order|transfer/i.test(text)) category = 'Financial or booking action'
  else if (/delete|remove|edit|update|change|cancel|register|enroll/i.test(text)) category = 'Account or data modification'
  return { valid: true, sensitive, category }
}

function StatusPill({ status }) {
  const normalized = String(status || '').toLowerCase()
  let kind = 'info'
  let label = status
  if (['completed', 'done', 'success'].includes(normalized)) {
    kind = 'success'
    label = 'Completed'
  } else if (['needs_approval', 'needs approval', 'waiting_for_approval', 'waiting for approval'].includes(normalized)) {
    kind = 'warning'
    label = 'Waiting for approval'
  } else if (['waiting_manual_auth', 'waiting_for_manual_auth'].includes(normalized)) {
    kind = 'warning'
    label = 'Manual verification needed'
  } else if (['paused', 'waiting_clarification'].includes(normalized)) {
    kind = 'warning'
    label = normalized === 'waiting_clarification' ? 'Clarification needed' : 'Paused'
  } else if (['pending', 'started', 'initializing'].includes(normalized)) {
    kind = 'info'
    label = 'Pending'
  } else if (['running', 'in_progress', 'in progress'].includes(normalized)) {
    kind = 'info'
    label = 'Running'
  } else if (['blocked', 'invalid', 'invalid request', 'blocked by safety policy'].includes(normalized)) {
    kind = 'danger'
    label = 'Blocked'
  } else if (['failed', 'not_done'].includes(normalized)) {
    kind = 'danger'
    label = 'Failed'
  } else if (['stopped', 'cancelled', 'not executed'].includes(normalized)) {
    kind = 'neutral'
    label = normalized === 'cancelled' || normalized === 'stopped' ? 'Cancelled' : (status || 'Cancelled')
  }
  return <span className={`status-pill ${kind}`}><i />{label}</span>
}

function Field({ label, children, hint }) {
  return <label className="field"><span className="field-label">{label}</span>{children}{hint && <small className="field-hint">{hint}</small>}</label>
}

function AuthScreen({ onAuthenticated }) {
  const [mode, setMode] = useState('login')
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  const changeMode = next => { setMode(next); setError(''); setMessage(''); setPassword(''); setConfirm('') }
  const submit = async event => {
    event.preventDefault(); setError(''); setMessage('')
    const cleanEmail = email.trim().toLowerCase()
    if (!/^\S+@\S+\.\S+$/.test(cleanEmail)) { setError('Enter a valid email address.'); return }
    if (password.length < 8) { setError('Use a password with at least 8 characters.'); return }
    setBusy(true)
    try {
      if (!API_BASE) {
        setError('Backend API URL is not configured.')
        return
      }
      if (mode === 'signup') {
        if (!name.trim()) { setError('Enter your name.'); return }
        if (password !== confirm) { setError('The passwords do not match.'); return }
        const resp = await axios.post(`${API_BASE}/api/auth/register`, {
          name: name.trim(),
          email: cleanEmail,
          password,
        })
        if (resp.data?.token) {
          axios.defaults.headers.common['Authorization'] = `Bearer ${resp.data.token}`
        }
        onAuthenticated(resp.data.user)
      } else {
        const resp = await axios.post(`${API_BASE}/api/auth/login`, {
          email: cleanEmail,
          password,
        })
        if (resp.data?.token) {
          axios.defaults.headers.common['Authorization'] = `Bearer ${resp.data.token}`
        }
        onAuthenticated(resp.data.user)
      }
    } catch (err) {
      setError(err?.response?.data?.detail || err?.message || 'Authentication failed.')
    } finally { setBusy(false) }
  }

  return <main className="auth-shell">
    <div className="auth-brand"><div className="brand-mark"><Link2 size={19}/></div><div><strong>JARVIS</strong><span>Your Autonomous AI Browser Assistant</span></div></div>
    <div className="auth-content">
      <section className="auth-card">
        <div className="auth-icon"><Bot size={22}/></div>
        <div className="eyebrow">YOUR AUTONOMOUS AI BROWSER ASSISTANT</div>
        <h1>{mode === 'login' ? 'Welcome back' : 'Create your account'}</h1>
        <p className="auth-subtitle">{mode === 'login' ? 'Sign in to continue to your live agent workspace and saved records.' : 'Create an account on the JARVIS backend to keep your sessions and tasks isolated.'}</p>
        <div className="auth-tabs"><button className={mode === 'login' ? 'active' : ''} onClick={() => changeMode('login')} type="button">Sign in</button><button className={mode === 'signup' ? 'active' : ''} onClick={() => changeMode('signup')} type="button">Sign up</button></div>
        <form onSubmit={submit} className="auth-form">
          {mode === 'signup' && <Field label="Full name"><input value={name} onChange={e => setName(e.target.value)} placeholder="Your name" autoComplete="name" required/></Field>}
          <Field label="Email address"><input value={email} onChange={e => setEmail(e.target.value)} type="email" placeholder="you@example.com" autoComplete="email" required/></Field>
          <Field label="Password" hint={mode === 'signup' ? 'At least 8 characters.' : undefined}><div className="auth-password"><input value={password} onChange={e => setPassword(e.target.value)} type={showPassword ? 'text' : 'password'} placeholder="Enter your password" autoComplete={mode === 'signup' ? 'new-password' : 'current-password'} required/><button type="button" onClick={() => setShowPassword(v => !v)} aria-label="Toggle password visibility">{showPassword ? <EyeOff size={17}/> : <Eye size={17}/>}</button></div></Field>
          {mode === 'signup' && <Field label="Confirm password"><input value={confirm} onChange={e => setConfirm(e.target.value)} type="password" placeholder="Re-enter your password" autoComplete="new-password" required/></Field>}
          {error && <div className="alert alert-error"><AlertCircle size={16}/>{error}</div>}
          {message && <div className="alert alert-info"><Activity size={16}/>{message}</div>}
          <button className="button primary auth-submit" type="submit" disabled={busy}>{busy ? <LoaderCircle className="spin" size={17}/> : mode === 'login' ? <LockKeyhole size={16}/> : <UserPlus size={16}/>} {mode === 'login' ? 'Sign in to JARVIS' : 'Create account'} <ArrowRight size={16}/></button>
        </form>
        <div className="auth-footnote"><ShieldCheck size={15}/><span>Authenticated with scrypt password hashing and HttpOnly session cookies stored securely on the backend.</span></div>
      </section>
      <aside className="auth-aside"><div className="aside-orb"><Sparkles size={26}/></div><div className="eyebrow">ONE PROMPT. MANY SITES.</div><h2>Your web tasks,<br/>under one roof.</h2><p>Enter a website, describe the outcome you need, and let JARVIS execute every step safely in a live browser with visual verification.</p><div className="auth-feature"><span><Globe2 size={17}/></span><div><strong>Work across websites</strong><small>Runs in visible Playwright Chromium.</small></div></div><div className="auth-feature"><span><ShieldCheck size={17}/></span><div><strong>Safety and approvals</strong><small>Restricted destinations are blocked. Sensitive actions pause for in-session approval.</small></div></div><div className="auth-feature"><span><Monitor size={17}/></span><div><strong>Live visual workspace</strong><small>Watch actions, DOM structure, and browser screenshots in real time.</small></div></div></aside>
    </div>
    <div className="auth-footer">© 2026 JARVIS <span>·</span> Your Autonomous AI Browser Assistant</div>
  </main>
}

function CredentialModal({ open, onClose, onSave }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [noLogin, setNoLogin] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  useEffect(() => { if (!open) { setUsername(''); setPassword(''); setNoLogin(false); setShowPassword(false) } }, [open])
  if (!open) return null
  const save = event => { event.preventDefault(); onSave({ username: noLogin ? '' : username.trim(), password: noLogin ? '' : password, noLogin }); onClose() }
  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) onClose() }}>
    <section className="dialog-card" role="dialog" aria-modal="true" aria-labelledby="credentials-title">
      <div className="dialog-icon"><LockKeyhole size={21}/></div><div className="eyebrow">OPTIONAL ONE-TIME SIGN-IN</div><h2 id="credentials-title">Website sign-in details</h2><p className="dialog-copy">These credentials are sent directly to the local backend session to log into the target portal. They are never saved in past records or browser localStorage.</p>
      <form onSubmit={save} className="dialog-form">
        <Field label="Username / email"><input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" disabled={noLogin} placeholder="Website username or email"/></Field>
        <Field label="Password"><div className="auth-password"><input value={password} onChange={e => setPassword(e.target.value)} type={showPassword ? 'text' : 'password'} autoComplete="current-password" disabled={noLogin} placeholder="Website password"/><button type="button" onClick={() => setShowPassword(v => !v)} aria-label="Toggle password visibility">{showPassword ? <EyeOff size={17}/> : <Eye size={17}/>}</button></div></Field>
        <label className="check-line"><input type="checkbox" checked={noLogin} onChange={e => setNoLogin(e.target.checked)}/><span>This website does not require a sign-in</span></label>
        <div className="alert alert-info"><LockKeyhole size={15}/> Credentials are provided only for this immediate session.</div>
        <div className="dialog-actions"><button type="button" className="button secondary" onClick={onClose}>Cancel</button><button type="submit" className="button primary">Save for this request</button></div>
      </form>
    </section>
  </div>
}

// ═════════════════════════════════════════════════════════════════════════════
// 4-PANE LIVE AGENT WORKSPACE (Issue 1, Issue 6, Issue 7)
// ═════════════════════════════════════════════════════════════════════════════

function AgentWorkspace({ task, maxSteps = 25, onStop, onPause, onResume, onRetry, onOpenReport, onApprovalDecision, onTaskPatch, onNewTask, onViewRecords }) {
  const [screenshotTimestamp, setScreenshotTimestamp] = useState(Date.now())
  const [screenshotError, setScreenshotError] = useState(false)
  const [approvalSubmitting, setApprovalSubmitting] = useState(false)
  const [stopSubmitting, setStopSubmitting] = useState(false)
  const [pauseBusy, setPauseBusy] = useState(false)
  const [clarificationText, setClarificationText] = useState('')
  const [centerView, setCenterView] = useState('screenshot') // 'screenshot' | 'dom' | 'html'
  const [htmlPreview, setHtmlPreview] = useState('')
  const [htmlPreviewBusy, setHtmlPreviewBusy] = useState(false)
  const [domTab, setDomTab] = useState('buttons') // 'buttons' | 'links' | 'inputs' | 'tables' | 'text'
  const [actionBusy, setActionBusy] = useState(false)
  const [actionNotice, setActionNotice] = useState(null)
  const [domSearch, setDomSearch] = useState('')
  const [fieldInputs, setFieldInputs] = useState({})
  const eventsBottomRef = useRef(null)

  // Auto-scroll event feed on new events
  useEffect(() => {
    if (eventsBottomRef.current) {
      eventsBottomRef.current.scrollIntoView({ behavior: 'smooth' })
    }
  }, [task?.events?.length])

  // Trigger screenshot reload when step or status updates
  useEffect(() => {
    setScreenshotTimestamp(Date.now())
    setScreenshotError(false)
  }, [task?.id, task?.step, task?.current_action, task?.status, task?.updated_at])

  // Auto-retry screenshot when temporary error occurs while agent is running
  useEffect(() => {
    if (screenshotError && !['completed', 'failed', 'stopped', 'not_done', 'cancelled', 'blocked', 'invalid'].includes(task?.status)) {
      const timer = setTimeout(() => {
        setScreenshotError(false)
        setScreenshotTimestamp(Date.now())
      }, 1500)
      return () => clearTimeout(timer)
    }
  }, [screenshotError, task?.status])

  const screenshotUrl = `${API_BASE}/api/automation/${task.id}/screenshot?t=${screenshotTimestamp}`

  useEffect(() => {
    if (centerView !== 'html' || !task?.id || !API_BASE) return
    let cancelled = false
    setHtmlPreviewBusy(true)
    axios.get(`${API_BASE}/api/automation/${task.id}/html`, { timeout: 8000 })
      .then(res => {
        if (!cancelled) {
          setHtmlPreview(String(res.data?.html_text || ''))
        }
      })
      .catch(() => {
        if (!cancelled) setHtmlPreview('Sanitized page source is not available right now.')
      })
      .finally(() => {
        if (!cancelled) setHtmlPreviewBusy(false)
      })
    return () => { cancelled = true }
  }, [centerView, task?.id, task?.step, task?.updated_at])
  const isPendingApproval = Boolean(task?.pending_approval) && ['needs_approval', 'waiting_for_approval'].includes(task.status)
  const isPausedState = Boolean(task?.paused || task?.manual_intervention || ['paused', 'waiting_manual_auth', 'waiting_for_manual_auth', 'waiting_clarification'].includes(task.status))
  const isFinished = ['completed', 'failed', 'stopped', 'not_done', 'cancelled', 'blocked', 'invalid'].includes(task.status)

  const handlePauseClick = async () => {
    if (!onPause) return
    setPauseBusy(true)
    try { await onPause() } finally { setPauseBusy(false) }
  }

  const handleResumeClick = async () => {
    if (!onResume) return
    setPauseBusy(true)
    try {
      await onResume(task?.manual_intervention?.pause_request_id, clarificationText)
      setClarificationText('')
    } finally {
      setPauseBusy(false)
    }
  }

  const handleApprove = async () => {
    setApprovalSubmitting(true)
    try {
      await onApprovalDecision(true)
    } finally {
      setApprovalSubmitting(false)
    }
  }

  const handleReject = async () => {
    setApprovalSubmitting(true)
    try {
      await onApprovalDecision(false)
    } finally {
      setApprovalSubmitting(false)
    }
  }

  const handleStop = async () => {
    setStopSubmitting(true)
    try {
      await onStop()
    } finally {
      setStopSubmitting(false)
    }
  }

  const handleManualAction = async (action_type, target, value = '') => {
    if (!task?.id || actionBusy) return
    setActionBusy(true)
    setActionNotice(null)
    try {
      const res = await axios.post(`${API_BASE}/api/automation/${task.id}/act`, {
        action_type,
        target,
        value
      })
      if (res.data?.success) {
        setActionNotice({ type: 'success', text: `Action "${action_type}" executed on ${target}` })
        if (onTaskPatch) {
          onTaskPatch({
            latest_dom: res.data.latest_dom || task.latest_dom,
            current_url: res.data.current_url || task.current_url,
            current_title: res.data.current_title || task.current_title,
          })
        }
        setScreenshotTimestamp(Date.now())
      } else {
        setActionNotice({ type: 'error', text: res.data?.error || 'Action failed' })
      }
    } catch (err) {
      setActionNotice({ type: 'error', text: err.response?.data?.detail || err.message || 'Action failed' })
    } finally {
      setActionBusy(false)
    }
  }

  const dom = task.latest_dom || {}
  const interactive = dom.interactive || {}
  const elements = dom.elements || []
  const linksList = interactive.links || []
  const buttonsList = interactive.buttons || []
  const inputsList = interactive.inputs || []
  const tablesList = dom.tables || []
  const textSnippet = dom.text_snippet || ''
  const linksCount = linksList.length
  const buttonsCount = buttonsList.length
  const inputsCount = inputsList.length
  const tablesCount = dom.tables_count ?? tablesList.length

  const filteredElements = useMemo(() => {
    if (!domSearch.trim()) return elements
    const q = domSearch.toLowerCase()
    return elements.filter(el =>
      (el.id && el.id.toLowerCase().includes(q)) ||
      (el.text && el.text.toLowerCase().includes(q)) ||
      (el.tag && el.tag.toLowerCase().includes(q)) ||
      (el.placeholder && el.placeholder.toLowerCase().includes(q)) ||
      (el.name && el.name.toLowerCase().includes(q)) ||
      (el.role && el.role.toLowerCase().includes(q))
    )
  }, [elements, domSearch])

  const liveTargetUrl = cleanUrl(task.current_url || task.url)

  return (
    <div className="workspace-shell">
      {/* ── WORKSPACE TOP BAR ────────────────────────────────────────── */}
      <div className="workspace-header">
        <div className="workspace-title-box">
          <div className="eyebrow"><span /> LIVE AGENT WORKSPACE</div>
          <div className="workspace-headline">
            <h2>{task.prompt || 'Autonomous Browser Task'}</h2>
            <StatusPill status={task.lifecycle_status || task.status} />
          </div>
          <div className="workspace-meta">
            <span className="ws-task-id">SESSION: <strong>{task.id}</strong></span>
            <span className="ws-sep">·</span>
            <span className="ws-target-link">
              <Globe2 size={13} />
              <a href={liveTargetUrl} target="_blank" rel="noreferrer" title="Open destination in browser">
                {task.current_url || task.url} <ArrowUpRight size={12} />
              </a>
            </span>
            {task.current_title && (
              <>
                <span className="ws-sep">·</span>
                <span className="ws-page-title" title={task.current_title}>
                  Page: <strong>{task.current_title}</strong>
                </span>
              </>
            )}
            <span className="ws-sep">·</span>
            <a
              href={liveTargetUrl}
              target="_blank"
              rel="noreferrer"
              className="ws-live-link-pill"
              title="Open current live DOM page in a separate browser tab"
            >
              <ExternalLink size={12} /> Open Live Page
            </a>
          </div>
        </div>

        <div className="workspace-actions">
          {!isFinished && !isPausedState && onPause && (
            <button
              className="button secondary small"
              onClick={handlePauseClick}
              disabled={pauseBusy}
              title="Pause agent cleanly at next step without closing browser"
            >
              {pauseBusy ? <LoaderCircle size={14} className="spin" /> : <Pause size={14} />}
              Pause
            </button>
          )}
          {!isFinished && isPausedState && onResume && (
            <button
              className="button primary small"
              onClick={handleResumeClick}
              disabled={pauseBusy}
              title="Verify browser state and resume execution"
            >
              {pauseBusy ? <LoaderCircle size={14} className="spin" /> : <Play size={14} />}
              Resume
            </button>
          )}
          {!isFinished && (
            <button
              className="button danger-ghost"
              onClick={handleStop}
              disabled={stopSubmitting}
              title="Stop Playwright agent and clean up browser"
            >
              {stopSubmitting ? <LoaderCircle size={15} className="spin" /> : <Square size={14} />}
              Cancel Task
            </button>
          )}
          {isFinished && onRetry && (
            <button
              className="button secondary small"
              onClick={() => onRetry(task.id)}
              title="Start a safe fresh retry run"
            >
              <RotateCcw size={14} /> Retry Safe Task
            </button>
          )}
          {onOpenReport && (
            <button className="button secondary small" onClick={() => onOpenReport(task.id)}>
              <FileText size={14} /> View Report
            </button>
          )}
          <button className="button primary small" onClick={onNewTask}>
            <Plus size={14} /> New Task
          </button>
        </div>
      </div>

      {/* ── 3-COLUMN MAIN GRID ──────────────────────────────────────── */}
      <div className="workspace-grid">
        {/* ── LEFT PANE: Task & Status ──────────────────────────────── */}
        <section className="ws-panel ws-left-pane">
          <div className="ws-card">
            <div className="ws-card-header">
              <Terminal size={16} />
              <h3>Task Instruction</h3>
            </div>
            <div className="ws-instruction-box">
              <p>{task.prompt}</p>
            </div>
            <div className="ws-meta-row">
              <span className="ws-label">TARGET URL</span>
              <a href={liveTargetUrl} target="_blank" rel="noreferrer" className="ws-url-val">
                {task.current_url || task.url} <ExternalLink size={12} />
              </a>
            </div>
            <div className="ws-meta-row">
              <span className="ws-label">STATUS</span>
              <StatusPill status={task.status} />
            </div>
            <div className="ws-meta-row">
              <span className="ws-label">STEP PROGRESS</span>
              <span className="ws-step-indicator">
                Step <strong>{task.step || 1}</strong> of {maxSteps}
              </span>
            </div>
            {task.current_subgoal && (
              <div className="ws-meta-row">
                <span className="ws-label">ACTIVE SUBGOAL</span>
                <span style={{ fontSize: '12px', fontWeight: 600, color: '#0f172a' }}>
                  {task.current_subgoal.description}
                </span>
              </div>
            )}
            {(task.subgoals || []).length > 0 && (
              <div className="subgoal-list">
                {task.subgoals.map((sg, idx) => (
                  <div key={sg.id || idx} className={`subgoal-row ${sg.completed ? 'completed' : sg.status === 'blocked' ? 'blocked' : ''}`}>
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600, color: '#0f172a' }}>{sg.id}: {sg.description}</div>
                      {sg.verification_evidence && (
                        <small style={{ color: '#15803d', display: 'block', marginTop: '2px' }}>{sg.verification_evidence}</small>
                      )}
                      {sg.retry_count > 0 && (
                        <small style={{ color: '#b45309', display: 'block' }}>Retries: {sg.retry_count}</small>
                      )}
                    </div>
                    <span className={`subgoal-badge ${sg.completed ? 'completed' : sg.status === 'blocked' ? 'blocked' : ''}`}>
                      {sg.completed ? 'done' : (sg.status || 'pending')}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="ws-card">
            <div className="ws-card-header">
              <ShieldCheck size={16} />
              <h3>Security & Verification</h3>
            </div>
            <div className="ws-sec-item">
              <CheckCircle2 size={15} className="sec-ok" />
              <div>
                <strong>Destination Verified</strong>
                <small>Destination cleared safety policies</small>
              </div>
            </div>
            <div className="ws-sec-item">
              <CheckCircle2 size={15} className="sec-ok" />
              <div>
                <strong>Strict URL / Prompt Separation</strong>
                <small>Credentials & prompt kept out of URL</small>
              </div>
            </div>
            <div className="ws-sec-item">
              <CheckCircle2 size={15} className={task.verified ? 'sec-ok' : 'sec-neutral'} />
              <div>
                <strong>Intent-Specific Verification</strong>
                <small>{task.verified ? 'Verified on real outcome' : 'Awaiting completion checks'}</small>
              </div>
            </div>
          </div>
        </section>

        {/* ── CENTER PANE: Live Playwright Browser ──────────────────── */}
        <section className="ws-panel ws-center-pane">
          <div className="browser-window">
            <div className="browser-chrome-bar">
              <div className="browser-dots">
                <span className="dot red" />
                <span className="dot yellow" />
                <span className="dot green" />
              </div>
              <div className="browser-address-bar">
                <LockKeyhole size={12} className="addr-lock" />
                <span className="browser-current-url" title={task.current_url || task.url}>
                  {task.current_url || task.url}
                </span>
                {!isFinished && <LoaderCircle size={13} className="spin addr-spinner" />}
              </div>

              {/* View Switcher Tabs: Screenshot | Inspect DOM | Page HTML */}
              <div className="browser-view-tabs">
                <button
                  type="button"
                  className={`bview-btn ${centerView === 'screenshot' ? 'active' : ''}`}
                  onClick={() => setCenterView('screenshot')}
                  title="View live Playwright desktop screenshot"
                >
                  <Monitor size={12} /> Screenshot
                </button>
                <button
                  type="button"
                  className={`bview-btn ${centerView === 'dom' ? 'active' : ''}`}
                  onClick={() => setCenterView('dom')}
                  title="Inspect extracted DOM interactive elements"
                >
                  <Code size={12} /> DOM ({elements.length})
                </button>
                <button
                  type="button"
                  className={`bview-btn ${centerView === 'html' ? 'active' : ''}`}
                  onClick={() => setCenterView('html')}
                  title="View sanitized read-only page source"
                >
                  <Layers size={12} /> Page HTML
                </button>
              </div>

              <a
                href={liveTargetUrl}
                target="_blank"
                rel="noreferrer"
                className="browser-open-btn"
                title="Open live website in a new tab"
              >
                <ExternalLink size={13} />
                <span>Open in Tab</span>
              </a>

              <button
                className="icon-button browser-reload-btn"
                onClick={() => setScreenshotTimestamp(Date.now())}
                title="Refresh Screenshot"
              >
                <RefreshCw size={14} />
              </button>
            </div>

            <div className="browser-viewport">
              {centerView === 'screenshot' && (
                <>
                  <div className="browser-watermark">
                    <Monitor size={12} />
                    <span>LIVE PLAYWRIGHT CHROMIUM (READ-ONLY VIEW)</span>
                  </div>

                  {task.has_screenshot && !screenshotError ? (
                    <img
                      src={screenshotUrl}
                      alt="Live Playwright Chromium View"
                      className="browser-screenshot-img"
                      onError={() => setScreenshotError(true)}
                    />
                  ) : (
                    <div className="browser-fallback">
                      <Monitor size={42} />
                      <strong>{task.has_screenshot ? 'Screenshot temporarily unavailable' : 'Playwright Chromium Window Active'}</strong>
                      <p>
                        {isFinished
                          ? 'Session ended — no captured browser frame is stored for this view.'
                          : 'Browser session is running on local desktop. Waiting for rendered Chromium screenshot...'}
                      </p>
                      <button
                        className="button secondary small"
                        onClick={() => { setScreenshotError(false); setScreenshotTimestamp(Date.now()) }}
                      >
                        <RefreshCw size={13} /> Try reloading frame
                      </button>
                    </div>
                  )}
                </>
              )}

              {centerView === 'dom' && (
                <div className="browser-dom-inspector">
                  <div className="bdom-head">
                    <div>
                      <strong>Extracted DOM Elements ({elements.length})</strong>
                      <div style={{ fontSize: '11px', color: '#94a3b8' }}>
                        Accessible elements discovered by Playwright on current page
                      </div>
                    </div>
                    <input
                      type="text"
                      className="bdom-search"
                      placeholder="Filter elements (text, tag, ID)..."
                      value={domSearch}
                      onChange={e => setDomSearch(e.target.value)}
                    />
                  </div>

                  {filteredElements.length === 0 ? (
                    <div style={{ textAlign: 'center', padding: '30px', color: '#94a3b8', fontSize: '12px' }}>
                      No elements match your filter or page has no interactive elements.
                    </div>
                  ) : (
                    <div className="bdom-elements-list">
                      {filteredElements.map((el, idx) => {
                        const isInput = el.tag === 'input' || el.tag === 'textarea' || el.role === 'textbox'
                        return (
                          <div key={idx} className="bdom-card">
                            <div className="bdom-card-info">
                              <div className="bdom-card-top">
                                <span className="bdom-card-tag">{el.tag || el.role || 'element'}</span>
                                <span className="bdom-card-id">{el.id}</span>
                                {el.viewport_zone && <span className="zone-pill">{el.viewport_zone}</span>}
                                {el.in_viewport === false && <span className="zone-pill">offscreen</span>}
                                {(el.duplicate_count || 0) > 1 && <span className="zone-pill">dup x{el.duplicate_count}</span>}
                                {el.type && <span style={{ fontSize: '10px', color: '#64748b' }}>type={el.type}</span>}
                                {el.name && <span style={{ fontSize: '10px', color: '#64748b' }}>name={el.name}</span>}
                              </div>
                              <div className="bdom-card-text">
                                {el.text || el.placeholder || el.aria_label || el.name || '—'}
                              </div>
                            </div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              {isInput ? (
                                <div className="dom-item-input-group">
                                  <input
                                    type="text"
                                    placeholder="Enter text..."
                                    value={fieldInputs[el.id] || ''}
                                    onChange={e => setFieldInputs({ ...fieldInputs, [el.id]: e.target.value })}
                                  />
                                  <button
                                    type="button"
                                    className="bdom-card-act-btn"
                                    disabled={actionBusy}
                                    onClick={() => handleManualAction('fill', el.id, fieldInputs[el.id] || '')}
                                  >
                                    Fill
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  className="bdom-card-act-btn"
                                  disabled={actionBusy}
                                  onClick={() => handleManualAction('click', el.id)}
                                >
                                  <MousePointerClick size={12} /> Click
                                </button>
                              )}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>
              )}

              {centerView === 'html' && (
                <div className="browser-html-preview" style={{ height: '100%', overflow: 'auto', padding: '12px', background: '#0f172a', color: '#e2e8f0' }}>
                  <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '8px' }}>
                    Sanitized read-only source snapshot (scripts disabled · redacted)
                  </div>
                  <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word', fontSize: '11px', lineHeight: 1.45, fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                    {htmlPreviewBusy ? 'Loading sanitized page source...' : (htmlPreview || 'No page source captured yet.')}
                  </pre>
                </div>
              )}
            </div>

            <div className="browser-footer">
              <span>{task.current_title ? `Title: ${task.current_title}` : 'Page loaded in Playwright'}</span>
              <span>Viewport: 1280 × 800</span>
            </div>
          </div>
        </section>

        {/* ── RIGHT PANE: DOM Observation & AI Reasoning ────────────── */}
        <section className="ws-panel ws-right-pane">
          {/* Manual Intervention / Auth / Clarification Card */}
          {isPausedState && (
            <div className="ws-intervention-card">
              <div className="ws-intervention-head">
                <MessageSquare size={20} />
                <div>
                  <strong>
                    {task.manual_intervention?.type === 'manual_auth'
                      ? 'Manual Authentication / CAPTCHA Required'
                      : task.manual_intervention?.type === 'clarification'
                      ? 'Clarification Requested'
                      : 'Task Paused (Browser Preserved)'}
                  </strong>
                  <small>
                    Visible Chromium remains open with your session preserved.
                  </small>
                </div>
              </div>
              <div className="ws-intervention-body">
                <p style={{ margin: 0 }}>
                  {task.manual_intervention?.reason || 'Complete verification directly in the visible Chromium window, then click Resume.'}
                </p>
                {task.manual_intervention?.url && (
                  <small style={{ color: '#475569', wordBreak: 'break-all' }}>
                    Page: {task.manual_intervention.url}
                  </small>
                )}
                {task.manual_intervention?.type === 'clarification' && (
                  <input
                    type="text"
                    className="ws-clarify-input"
                    placeholder="Provide clarification for JARVIS (e.g., choose container or item)..."
                    value={clarificationText}
                    onChange={e => setClarificationText(e.target.value)}
                  />
                )}
              </div>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                <button
                  className="button primary small"
                  onClick={handleResumeClick}
                  disabled={pauseBusy}
                >
                  {pauseBusy ? <LoaderCircle size={14} className="spin" /> : <Play size={14} />}
                  {task.manual_intervention?.type === 'manual_auth' ? 'Completed in Browser — Resume' : 'Resume Task'}
                </button>
                <button className="button danger-ghost small" onClick={handleStop} disabled={stopSubmitting}>
                  <Square size={13} /> Cancel Task
                </button>
              </div>
            </div>
          )}

          {/* Human Approval Alert Card (JARVIS Section 9) */}
          {isPendingApproval && (
            <div className="ws-approval-alert-card">
              <div className="ws-approval-head">
                <AlertTriangle size={20} className="alert-icon" />
                <div>
                  <strong>Human Approval Required</strong>
                  <small>JARVIS paused before consequential action</small>
                </div>
              </div>
              <div className="ws-approval-details">
                <p>
                  <strong>Proposed Action:</strong>{' '}
                  {task.pending_approval?.action || 'Consequential operation'}
                </p>
                {task.pending_approval?.website && (
                  <p>
                    <strong>Target Website:</strong>{' '}
                    <span style={{ wordBreak: 'break-all' }}>{task.pending_approval.website}</span>
                  </p>
                )}
                {task.pending_approval?.target && (
                  <p>
                    <strong>Target Element:</strong>{' '}
                    <code>{task.pending_approval.target}</code>
                  </p>
                )}
                {task.pending_approval?.value && (
                  <p>
                    <strong>Value:</strong>{' '}
                    <code>{task.pending_approval.value}</code>
                  </p>
                )}
                {task.pending_approval?.expected_result && (
                  <p>
                    <strong>Expected Outcome:</strong>{' '}
                    {task.pending_approval.expected_result}
                  </p>
                )}
                <small>
                  {task.pending_approval?.reason ||
                    'This action may submit data, change account records, or perform a transaction.'}
                </small>
              </div>
              <div className="ws-approval-actions">
                <button
                  className="button secondary small"
                  onClick={handleReject}
                  disabled={approvalSubmitting}
                >
                  <X size={14} /> Deny
                </button>
                <button
                  className="button primary small"
                  onClick={handleApprove}
                  disabled={approvalSubmitting}
                >
                  {approvalSubmitting ? <LoaderCircle size={14} className="spin" /> : <Check size={14} />}
                  Approve &amp; Execute Once
                </button>
              </div>
              <p className="ws-approval-footnote">
                Single-use authorization bound to this exact action &amp; target in the live browser session.
              </p>
            </div>
          )}

          {/* DOM Observation Summary & Interactive Inspection */}
          <div className="ws-card">
            <div className="ws-card-header">
              <Globe2 size={16} />
              <h3>DOM Observation</h3>
              {(dom.modals?.length > 0 || dom.forms?.length > 0 || dom.frames_count > 1) && (
                <span style={{ fontSize: '10px', color: '#475569', background: '#f1f5f9', padding: '2px 6px', borderRadius: '4px' }}>
                  {dom.modals?.length > 0 ? `${dom.modals.length} modal ` : ''}
                  {dom.forms?.length > 0 ? `${dom.forms.length} form ` : ''}
                  {dom.frames_count > 1 ? `${dom.frames_count} frames` : ''}
                </span>
              )}
              <a
                href={liveTargetUrl}
                target="_blank"
                rel="noreferrer"
                style={{ fontSize: '11px', color: '#2563eb', display: 'inline-flex', alignItems: 'center', gap: '3px', marginLeft: 'auto' }}
                title="Open current page in browser"
              >
                <ExternalLink size={11} /> Open Page
              </a>
            </div>

            {/* Clickable Metric Tabs */}
            <div className="dom-metrics-grid">
              <div
                className={`dom-metric ${domTab === 'buttons' ? 'active' : ''}`}
                onClick={() => setDomTab('buttons')}
                title="Inspect buttons"
              >
                <span className="dom-num">{buttonsCount}</span>
                <span className="dom-label">Buttons</span>
              </div>
              <div
                className={`dom-metric ${domTab === 'links' ? 'active' : ''}`}
                onClick={() => setDomTab('links')}
                title="Inspect links"
              >
                <span className="dom-num">{linksCount}</span>
                <span className="dom-label">Links</span>
              </div>
              <div
                className={`dom-metric ${domTab === 'inputs' ? 'active' : ''}`}
                onClick={() => setDomTab('inputs')}
                title="Inspect inputs"
              >
                <span className="dom-num">{inputsCount}</span>
                <span className="dom-label">Inputs</span>
              </div>
              <div
                className={`dom-metric ${domTab === 'tables' ? 'active' : ''}`}
                onClick={() => setDomTab('tables')}
                title="Inspect tables"
              >
                <span className="dom-num">{tablesCount}</span>
                <span className="dom-label">Tables</span>
              </div>
            </div>

            {/* Action Feedback Banner */}
            {actionNotice && (
              <div style={{
                marginTop: '8px',
                padding: '6px 10px',
                borderRadius: '5px',
                fontSize: '11px',
                background: actionNotice.type === 'success' ? '#ecfdf5' : '#fef2f2',
                color: actionNotice.type === 'success' ? '#065f46' : '#991b1b',
                border: `1px solid ${actionNotice.type === 'success' ? '#a7f3d0' : '#fecaca'}`
              }}>
                {actionNotice.text}
              </div>
            )}

            {/* Tab: Buttons */}
            {domTab === 'buttons' && (
              <div className="dom-items-list">
                {buttonsList.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: '16px', color: '#94a3b8', fontSize: '11px' }}>
                    No buttons detected on current view.
                  </div>
                ) : (
                  buttonsList.map((btn, idx) => {
                    const label = typeof btn === 'string' ? btn : (btn.text || btn.type || 'Button')
                    const target = typeof btn === 'string' ? btn : (btn.id || btn.text)
                    const badge = typeof btn === 'string' ? `btn_${idx + 1}` : (btn.id || `btn_${idx + 1}`)
                    const ctx = typeof btn === 'object' ? (btn.in_modal ? `[MODAL] ${btn.parent_context || ''}` : btn.parent_context || '') : ''
                    return (
                      <div key={idx} className="dom-item-row">
                        <div className="dom-item-info">
                          <span className="dom-item-id">{badge}</span>
                          <span className="dom-item-text">{ctx ? `${ctx} — ` : ''}{label}</span>
                        </div>
                        <button
                          type="button"
                          className="dom-item-act-btn"
                          disabled={actionBusy}
                          onClick={() => handleManualAction('click', target)}
                          title="Click this button as agent"
                        >
                          <MousePointerClick size={11} /> Click
                        </button>
                      </div>
                    )
                  })
                )}
              </div>
            )}

            {/* Tab: Links */}
            {domTab === 'links' && (
              <div className="dom-items-list">
                {linksList.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: '16px', color: '#94a3b8', fontSize: '11px' }}>
                    No links detected on current view.
                  </div>
                ) : (
                  linksList.map((lnk, idx) => {
                    const label = typeof lnk === 'string' ? lnk : (lnk.text || lnk.href || 'Link')
                    const target = typeof lnk === 'string' ? lnk : (lnk.id || lnk.text)
                    const badge = typeof lnk === 'string' ? `lnk_${idx + 1}` : (lnk.id || `lnk_${idx + 1}`)
                    return (
                      <div key={idx} className="dom-item-row">
                        <div className="dom-item-info">
                          <span className="dom-item-id">{badge}</span>
                          <span className="dom-item-text">{label}</span>
                        </div>
                        <button
                          type="button"
                          className="dom-item-act-btn"
                          disabled={actionBusy}
                          onClick={() => handleManualAction('click', target)}
                          title="Navigate through this link"
                        >
                          <ArrowRight size={11} /> Open
                        </button>
                      </div>
                    )
                  })
                )}
              </div>
            )}

            {/* Tab: Inputs */}
            {domTab === 'inputs' && (
              <div className="dom-items-list">
                {inputsList.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: '16px', color: '#94a3b8', fontSize: '11px' }}>
                    No input fields detected on current view.
                  </div>
                ) : (
                  inputsList.map((inp, idx) => {
                    const label = typeof inp === 'string' ? inp : (inp.placeholder || inp.name || inp.type || 'Input')
                    const target = typeof inp === 'string' ? inp : (inp.id || inp.placeholder || inp.name)
                    const stateKey = target || `inp_${idx + 1}`
                    const badge = typeof inp === 'string' ? `inp_${idx + 1}` : (inp.id || `inp_${idx + 1}`)
                    return (
                      <div key={idx} className="dom-item-row">
                        <div className="dom-item-info">
                          <span className="dom-item-id">{badge}</span>
                          <span className="dom-item-text">{label}</span>
                        </div>
                        <div className="dom-item-input-group">
                          <input
                            type="text"
                            placeholder="Value..."
                            value={fieldInputs[stateKey] || ''}
                            onChange={e => setFieldInputs({ ...fieldInputs, [stateKey]: e.target.value })}
                          />
                          <button
                            type="button"
                            className="dom-item-act-btn"
                            disabled={actionBusy}
                            onClick={() => handleManualAction('fill', target, fieldInputs[stateKey] || '')}
                          >
                            Fill
                          </button>
                        </div>
                      </div>
                    )
                  })
                )}
              </div>
            )}

            {/* Tab: Tables */}
            {domTab === 'tables' && (
              <div className="dom-table-wrap">
                {tablesList.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: '16px', color: '#94a3b8', fontSize: '11px' }}>
                    No data tables extracted from page.
                  </div>
                ) : (
                  tablesList.map((tbl, tIdx) => (
                    <div key={tIdx} style={{ marginBottom: '10px' }}>
                      <div style={{ fontSize: '11px', fontWeight: 600, color: '#475569', marginBottom: '4px' }}>
                        Table {tIdx + 1} ({tbl.length} rows)
                      </div>
                      <table className="dom-extracted-table">
                        <tbody>
                          {tbl.map((row, rIdx) => (
                            <tr key={rIdx}>
                              {row.map((cell, cIdx) => (
                                rIdx === 0 ? (
                                  <th key={cIdx}>{cell}</th>
                                ) : (
                                  <td key={cIdx}>{cell}</td>
                                )
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>

          {/* AI Reasoning & Action Proposal */}
          <div className="ws-card">
            <div className="ws-card-header">
              <Bot size={16} />
              <h3>AI Decision & Action</h3>
            </div>
            <div className="ai-decision-box">
              <div className="ai-action-tag">
                <Zap size={14} />
                <span>{task.current_action || 'Observing DOM...'}</span>
              </div>
              {task.last_decision && (
                <div className="ai-reason-text">
                  <span className="ai-reason-label">REASONING:</span>
                  <p>{task.last_decision.reasoning || 'Selecting optimal element based on user goal.'}</p>
                  {task.last_decision.target_element && (
                    <div className="ai-target-tag">
                      TARGET: <code>{task.last_decision.target_element}</code>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* ── BOTTOM PANE: Action Events & Artifacts (Issue 7) ───────── */}
      <div className="workspace-bottom-pane">
        <div className="ws-events-section">
          <div className="ws-card-header">
            <Activity size={16} />
            <h3>Execution Action Events & Playwright Log</h3>
            <span className="events-count-badge">{(task.events || []).length} events</span>
          </div>
          <div className="ws-events-stream">
            {(task.events || []).length === 0 ? (
              <div className="ws-events-empty">
                <LoaderCircle size={18} className="spin" />
                <span>Waiting for agent action events...</span>
              </div>
            ) : (
              (task.events || []).map((ev, idx) => (
                <div key={idx} className={`ws-event-row ${ev.type || 'info'}`}>
                  <span className="ws-event-time">
                    {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '—'}
                  </span>
                  <span className={`ws-event-tag ${ev.type || 'info'}`}>
                    {ev.type?.toUpperCase() || 'INFO'}
                  </span>
                  <div className="ws-event-content">
                    <strong>{ev.title || ev.message || 'Action executed'}</strong>
                    {ev.details && typeof ev.details === 'object' && (
                      <div className="ws-event-meta">
                        {ev.details.url && <span>URL: {ev.details.url}</span>}
                        {ev.details.summary && <span>{ev.details.summary}</span>}
                        {ev.details.action_type && (
                          <span>
                            Action: <strong>{ev.details.action_type}</strong> (
                            {ev.details.target_element || ''})
                          </span>
                        )}
                        {ev.details.reason && <span>Reason: {ev.details.reason}</span>}
                      </div>
                    )}
                  </div>
                </div>
              ))
            )}
            <div ref={eventsBottomRef} />
          </div>
        </div>

        <div className="ws-artifacts-section">
          <div className="ws-card-header">
            <Download size={16} />
            <h3>Execution Report, Verification &amp; Artifacts</h3>
          </div>
          <div className="ws-artifacts-body">
            {/* Final Outcome & Verification Evidence */}
            <div className={`ws-verify-card ${task.verified ? 'verified' : (task.result_status === 'not_done' || task.status === 'failed' || task.status === 'stopped') ? 'failed' : 'pending'}`}>
              <div className="ws-verify-head">
                {task.verified ? (
                  <CheckCircle2 size={18} className="sec-ok" />
                ) : (task.result_status === 'not_done' || task.status === 'failed' || task.status === 'stopped') ? (
                  <AlertOctagon size={18} className="sec-danger" />
                ) : (
                  <Clock3 size={18} className="sec-warn" />
                )}
                <strong>
                  {task.verified
                    ? 'Task Verified Complete'
                    : task.status === 'stopped' || task.lifecycle_status === 'cancelled'
                    ? 'Task Cancelled by User'
                    : task.result_status === 'not_done' || task.status === 'failed'
                    ? 'Verification Failed / Incomplete'
                    : 'Verification In Progress'}
                </strong>
                <span style={{ marginLeft: 'auto' }}>
                  <StatusPill status={task.lifecycle_status || task.status} />
                </span>
              </div>
              <p className="ws-verify-details">
                {task.verification_details || task.result_summary || task.result || 'JARVIS is observing and verifying browser state.'}
              </p>
              {task.error && (
                <p className="ws-verify-details" style={{ color: '#b91c1c', marginTop: '4px' }}>
                  <strong>Error / Limitation:</strong> {task.error}
                </p>
              )}
              {(task.subgoals || []).length > 0 && (
                <div style={{ marginTop: '8px', fontSize: '12px', color: '#475569' }}>
                  <strong>Subgoals Completed:</strong>{' '}
                  {task.subgoals.filter(sg => sg.completed || sg.status === 'completed').length} / {task.subgoals.length}
                </div>
              )}
            </div>

            {/* Extracted Information Summary */}
            {(task.extracted_data || []).length > 0 && (
              <div className="ws-downloads-box" style={{ marginBottom: '12px' }}>
                <span className="ws-section-subtitle">EXTRACTED INFORMATION ({task.extracted_data.length})</span>
                <div className="ws-files-list">
                  {task.extracted_data.slice(-5).map((item, idx) => (
                    <div key={idx} className="ws-file-item" style={{ alignItems: 'flex-start' }}>
                      <FileText size={15} className="file-icon" />
                      <div className="file-info" style={{ width: '100%' }}>
                        <strong>{(item.type || 'extract').toUpperCase()}</strong>
                        <small style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', display: 'block', marginTop: '2px' }}>
                          {item.content
                            ? String(item.content).slice(0, 320)
                            : item.rows
                            ? `${item.rows.length} row(s): ${JSON.stringify(item.rows.slice(0, 3))}`
                            : item.items
                            ? `${item.items.length} link(s): ${item.items.slice(0, 5).map(l => l.text || l.href).join(', ')}`
                            : item.info
                            ? `${item.info.title || ''} — ${String(item.info.text_excerpt || '').slice(0, 240)}`
                            : JSON.stringify(item).slice(0, 240)}
                        </small>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Downloaded Files List */}
            <div className="ws-downloads-box">
              <span className="ws-section-subtitle">DOWNLOADED FILES &amp; ARTIFACTS</span>
              {(task.downloaded_files || []).length === 0 ? (
                <div className="ws-no-files">
                  <small>No downloaded files in this session yet.</small>
                </div>
              ) : (
                <div className="ws-files-list">
                  {task.downloaded_files.map((file, fIdx) => {
                    const fileName = typeof file === 'string' ? file.split(/[\\/]/).pop() : file.filename || file.name || file.path || `artifact_${fIdx + 1}`
                    const downloadUrl = `${API_BASE}/api/automation/${task.id}/download/${encodeURIComponent(fileName)}`
                    return (
                      <div key={fIdx} className="ws-file-item">
                        <FileText size={16} className="file-icon" />
                        <div className="file-info">
                          <strong>{fileName}</strong>
                          {file.size_bytes > 0 && <small>{Math.max(1, Math.round(file.size_bytes / 1024))} KB ({file.size_bytes} bytes)</small>}
                        </div>
                        <a
                          href={downloadUrl}
                          className="button subtle small ws-dl-btn"
                          download={fileName}
                          target="_blank"
                          rel="noreferrer"
                        >
                          <Download size={13} /> Download
                        </a>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

// ═════════════════════════════════════════════════════════════════════════════
// MAIN APPLICATION COMPONENT
// ═════════════════════════════════════════════════════════════════════════════

function App() {
  const [user, setUser] = useState(null)
  const [authChecking, setAuthChecking] = useState(true)
  const [view, setView] = useState('console') // 'console' | 'workspace' | 'records' | 'approvals'
  const [url, setUrl] = useState('')
  const [prompt, setPrompt] = useState('')
  const [credentials, setCredentials] = useState({ username: '', password: '', noLogin: false })
  const [credentialModal, setCredentialModal] = useState(false)
  const [records, setRecords] = useState([])
  const [logs, setLogs] = useState([])
  const [approvals, setApprovals] = useState([])
  const [selectedId, setSelectedId] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [search, setSearch] = useState('')
  const [mobileMenu, setMobileMenu] = useState(false)

  // Active Live Agent Workspace Task State
  const [activeTask, setActiveTask] = useState(() => {
    try { return JSON.parse(sessionStorage.getItem(ACTIVE_TASK_KEY) || 'null') } catch { return null }
  })
  const [backendHealthy, setBackendHealthy] = useState(false)
  const [healthData, setHealthData] = useState(null)
  const [backendHistory, setBackendHistory] = useState([])
  const [selectedReportId, setSelectedReportId] = useState(null)
  const [loadedReport, setLoadedReport] = useState(null)
  const [llmDiag, setLlmDiag] = useState(null)
  const [llmDiagBusy, setLlmDiagBusy] = useState(false)

  // Real HTTP probe for backend health & non-secret runtime settings
  useEffect(() => {
    if (!API_BASE) {
      setBackendHealthy(false)
      return
    }
    let isMounted = true
    const checkHealth = async () => {
      try {
        const resp = await axios.get(`${API_BASE}/health`, { timeout: 3500 })
        if (isMounted) {
          setBackendHealthy(resp.status === 200)
          if (resp.data) setHealthData(resp.data)
        }
      } catch {
        if (isMounted) setBackendHealthy(false)
      }
    }
    checkHealth()
    const interval = setInterval(checkHealth, 8000)
    return () => {
      isMounted = false
      clearInterval(interval)
    }
  }, [])

  const fetchBackendHistory = async () => {
    if (!API_BASE) return
    try {
      const resp = await axios.get(`${API_BASE}/api/automation/history?limit=100`, { timeout: 5000 })
      if (Array.isArray(resp.data?.tasks)) setBackendHistory(resp.data.tasks)
    } catch {}
  }

  useEffect(() => {
    if (user && backendHealthy) fetchBackendHistory()
  }, [user?.email, backendHealthy, view])

  // Verify authenticated backend session cookie on startup and clear stale state on 401
  useEffect(() => {
    if (!API_BASE) {
      setAuthChecking(false)
      return
    }
    let mounted = true
    axios.get(`${API_BASE}/api/auth/me`, { timeout: 5000 })
      .then(res => {
        if (mounted && res.data?.user) setUser(res.data.user)
      })
      .catch(() => {
        if (mounted) {
          delete axios.defaults.headers.common['Authorization']
          setUser(null)
        }
      })
      .finally(() => {
        if (mounted) setAuthChecking(false)
      })
    const interceptorId = axios.interceptors.response.use(
      response => response,
      err => {
        if (err?.response?.status === 401 && !String(err?.config?.url || '').includes('/api/auth/')) {
          delete axios.defaults.headers.common['Authorization']
          setUser(null)
        }
        return Promise.reject(err)
      }
    )
    return () => {
      mounted = false
      axios.interceptors.response.eject(interceptorId)
    }
  }, [])

  // Sync user-scoped local workspace caches (never passwords or session tokens)
  useEffect(() => {
    if (user) {
      setRecords(readArray(recordsKey(user.email)))
      setLogs(readArray(logsKey(user.email)))
      setApprovals(readArray(approvalsKey(user.email)))
    } else {
      setRecords([])
      setLogs([])
      setApprovals([])
      setBackendHistory([])
      setSelectedId(null)
    }
  }, [user?.email])

  // Sync active task to session storage
  useEffect(() => {
    if (activeTask) {
      sessionStorage.setItem(ACTIVE_TASK_KEY, JSON.stringify(activeTask))
    } else {
      sessionStorage.removeItem(ACTIVE_TASK_KEY)
    }
  }, [activeTask])

  // ── LIVE POLLING & SSE STREAM FOR ACTIVE TASK ──────────────────────────────
  useEffect(() => {
    if (!activeTask?.id || !API_BASE) return

    const taskId = activeTask.id
    const isFinished = ['completed', 'failed', 'stopped', 'not_done', 'cancelled', 'blocked', 'invalid'].includes(activeTask.status)

    // Fallback & continuous polling for robust status sync
    let timer = null
    const pollStatus = async () => {
      try {
        const resp = await axios.get(`${API_BASE}/api/automation/${taskId}/status`)
        const data = resp.data
        if (data) {
          setActiveTask(prev => {
            if (!prev || prev.id !== taskId) return prev
            return {
              ...prev,
              status: data.status,
              lifecycle_status: data.lifecycle_status || prev.lifecycle_status,
              step: data.step,
              current_url: data.current_url || prev.current_url,
              current_title: data.current_title || prev.current_title,
              current_action: data.current_action || prev.current_action,
              result_status: data.result_status,
              result_summary: data.result_summary,
              error: data.error || prev.error,
              latest_dom: data.latest_dom || prev.latest_dom,
              pending_approval: data.pending_approval,
              manual_intervention: data.manual_intervention ?? null,
              paused: Boolean(data.paused),
              browser_resumable: Boolean(data.browser_resumable),
              current_subgoal: data.current_subgoal || null,
              downloaded_files: data.downloaded_files || prev.downloaded_files,
              extracted_data: data.extracted_data || prev.extracted_data || [],
              subgoals: data.subgoals || prev.subgoals || [],
              failed_actions: data.failed_actions || prev.failed_actions || [],
              recovery_actions: data.recovery_actions || prev.recovery_actions || [],
              visited_urls: data.visited_urls || prev.visited_urls || [],
              final_report: data.final_report || prev.final_report || null,
              has_screenshot: Boolean(data.has_screenshot),
              events: data.events?.length ? data.events : prev.events,
              verified: Boolean(data.verified),
              verification_evidence: data.verification_evidence || '',
              verification_details: data.verification_evidence || data.verification_details,
              last_decision: data.last_decision || prev.last_decision,
              updated_at: data.updated_at || isoNow(),
            }
          })

          // If finished, sync final record to past records
          if (['completed', 'failed', 'stopped', 'not_done', 'cancelled', 'blocked', 'invalid'].includes(data.status)) {
            const finalStatus = data.status === 'completed' ? 'Completed' : (data.status === 'stopped' || data.lifecycle_status === 'cancelled') ? 'Cancelled' : data.lifecycle_status === 'blocked' ? 'Blocked' : 'Failed'
            persistRecords(current => current.map(item =>
              item.id === taskId
                ? { ...item, status: finalStatus, result: data.result_summary || data.status, verified: data.verified }
                : item
            ))
          }
        }
      } catch (err) {
        // quiet poll errors
      }
    }

    if (!isFinished) {
      timer = setInterval(pollStatus, 1500)
    }

    // Set up SSE EventSource for real-time action events with auto-reconnection (Section G)
    let eventSource = null
    let reconnectTimeout = null
    let isCancelled = false

    const connectSSE = () => {
      if (isCancelled || isFinished) return
      try {
        eventSource = new EventSource(`${API_BASE}/api/automation/${taskId}/events`, { withCredentials: true })
        eventSource.onmessage = e => {
          try {
            const payload = JSON.parse(e.data)
            if (payload) {
              if (payload.type === 'stream_end') {
                setActiveTask(prev => {
                  if (!prev || prev.id !== taskId) return prev
                  return {
                    ...prev,
                    status: payload.status || prev.status,
                    lifecycle_status: payload.lifecycle_status || prev.lifecycle_status,
                    result_summary: payload.result_summary || prev.result_summary,
                    updated_at: isoNow(),
                  }
                })
                pollStatus()
                fetchBackendHistory()
                return
              }
              setActiveTask(prev => {
                if (!prev || prev.id !== taskId) return prev
                const existingEvents = prev.events || []
                if (payload.id && existingEvents.some(ev => ev.id === payload.id)) {
                  return prev
                }
                return {
                  ...prev,
                  events: [...existingEvents, payload],
                  updated_at: isoNow(),
                }
              })
            }
          } catch {
            // parse error
          }
        }
        eventSource.onerror = () => {
          try { eventSource?.close() } catch {}
          eventSource = null
          if (!isCancelled && !isFinished) {
            reconnectTimeout = setTimeout(connectSSE, 2000)
          }
        }
      } catch {
        if (!isCancelled && !isFinished) {
          reconnectTimeout = setTimeout(connectSSE, 2500)
        }
      }
    }

    connectSSE()

    return () => {
      isCancelled = true
      if (timer) clearInterval(timer)
      if (reconnectTimeout) clearTimeout(reconnectTimeout)
      if (eventSource) {
        try { eventSource.close() } catch {}
      }
    }
  }, [activeTask?.id, activeTask?.status])

  const addLog = (event, details = {}) => {
    if (!user) return
    const item = {
      id: `LOG-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
      at: isoNow(),
      event,
      website: safeUrlForRecords(details.website || ''),
      prompt: redactSecrets(details.prompt || '', details.secrets || [credentials.username, credentials.password]),
      detail: redactSecrets(details.detail || '', details.secrets || [credentials.username, credentials.password]),
      requestId: details.requestId || ''
    }
    setLogs(current => {
      const next = [item, ...current].slice(0, 300)
      saveArray(logsKey(user.email), next)
      return next
    })
  }

  const persistRecords = updater => {
    setRecords(current => {
      const next = typeof updater === 'function' ? updater(current) : updater
      saveArray(recordsKey(user.email), next)
      return next
    })
  }

  const persistApprovals = updater => {
    setApprovals(current => {
      const next = typeof updater === 'function' ? updater(current) : updater
      saveArray(approvalsKey(user.email), next)
      return next
    })
  }

  const selectedRecord = useMemo(() => records.find(r => r.id === selectedId) || null, [records, selectedId])
  const filteredRecords = useMemo(() => records.filter(r => `${r.url} ${r.prompt} ${r.status}`.toLowerCase().includes(search.toLowerCase())), [records, search])

  const authenticate = nextUser => {
    setUser(nextUser)
  }

  const logout = async () => {
    addLog('Signed out', { detail: 'The user ended the current JARVIS session.' })
    try {
      if (API_BASE) await axios.post(`${API_BASE}/api/auth/logout`)
    } catch {}
    delete axios.defaults.headers.common['Authorization']
    setUser(null)
    setActiveTask(null)
    setCredentials({ username: '', password: '', noLogin: false })
    setView('console')
  }

  const validate = () => {
    setError('')
    setNotice('')
    const safety = checkWebsiteSafety(url)
    if (!safety.safe) { setError(safety.reason); return { ok: false, safety } }
    if (prompt.trim().length < 5) { setError('Describe what you want JARVIS to do in at least 5 characters.'); return { ok: false } }
    return { ok: true, safety }
  }

  // ── START TASK WORKSPACE (Issue 1, Issue 2, Issue 8) ───────────────────────
  const startAgentTask = async (approved = true) => {
    const checked = validate()
    if (!checked.ok) {
      if (checked.safety && !checked.safety.safe) {
        const blocked = {
          id: makeId(),
          url: safeUrlForRecords(checked.safety.normalizedUrl || url.trim()),
          prompt: redactSecrets(prompt.trim(), [credentials.username, credentials.password]),
          status: 'Blocked by safety policy',
          createdAt: isoNow(),
          category: 'Safety policy',
          result: checked.safety.reason,
          approved: false,
          steps: ['Destination checked against restricted categories', 'Automation stopped before browser launch'],
          host: checked.safety.host || hostOf(url)
        }
        persistRecords(c => [blocked, ...c].slice(0, 200))
        setSelectedId(blocked.id)
        addLog('Website blocked by safety rules', { website: url, prompt, detail: checked.safety.reason, requestId: blocked.id })
        setError('')
        setNotice('This destination is blocked. No login details were used and no browser action was started.')
        setCredentials({ username: '', password: '', noLogin: false })
      }
      return
    }

    const classification = classifyInstruction(prompt)
    if (!classification.valid) {
      const invalid = {
        id: makeId(),
        url: safeUrlForRecords(checked.safety.normalizedUrl),
        prompt: redactSecrets(prompt.trim(), [credentials.username, credentials.password]),
        status: 'Invalid request',
        createdAt: isoNow(),
        category: classification.category,
        result: classification.reason,
        approved: false,
        steps: ['Website URL validated', 'Instruction could not be mapped to a clear action'],
        host: checked.safety.host
      }
      persistRecords(c => [invalid, ...c].slice(0, 200))
      setSelectedId(invalid.id)
      addLog('Invalid instruction rejected', { website: url, prompt, detail: classification.reason, requestId: invalid.id })
      setNotice('Request rejected before any browser interaction.')
      setCredentials({ username: '', password: '', noLogin: false })
      return
    }

    // STRICT URL / PROMPT SEPARATION (Issue 8)
    const normalizedTargetUrl = checked.safety.normalizedUrl
    const naturalInstruction = prompt.trim()
    const oneTimeCredentials = {
      username: credentials.noLogin ? '' : credentials.username.trim(),
      password: credentials.noLogin ? '' : credentials.password
    }
    setCredentials({ username: '', password: '', noLogin: false })
    setBusy(true)
    setError('')
    setNotice('')

    if (!API_BASE) {
      setError('Automation runtime is offline. Set VITE_AUTOMATION_API_URL in .env to connect the backend.')
      setBusy(false)
      return
    }

    try {
      // POST /api/automation/start (Issue 2)
      const payload = {
        url: normalizedTargetUrl,
        instruction: naturalInstruction,
        username: oneTimeCredentials.username,
        password: oneTimeCredentials.password,
        userApproved: approved,
      }

      const response = await axios.post(`${API_BASE}/api/automation/start`, payload, {
        headers: { 'Content-Type': 'application/json' },
        timeout: 20000,
      })

      const data = response.data || {}
      const taskId = data.task_id || makeId()

      if (data.allowed === false || data.status === 'invalid') {
        const blockMsg = data.reason || data.message || 'Blocked by JARVIS security policy.'
        const blockedRec = {
          id: taskId,
          url: safeUrlForRecords(normalizedTargetUrl),
          prompt: redactSecrets(naturalInstruction, [oneTimeCredentials.username, oneTimeCredentials.password]),
          status: 'Blocked',
          createdAt: isoNow(),
          category: 'Security policy',
          result: blockMsg,
          approved: false,
          steps: ['Backend pre-execution security validation blocked task'],
          host: hostOf(normalizedTargetUrl),
        }
        persistRecords(c => [blockedRec, ...c].slice(0, 200))
        addLog('Request blocked by backend security', { website: normalizedTargetUrl, prompt: naturalInstruction, detail: blockMsg, requestId: taskId })
        setError(blockMsg)
        return
      }

      setPrompt('')
      setSelectedReportId(null)
      setLoadedReport(null)
      const initialTask = {
        id: taskId,
        url: normalizedTargetUrl,
        prompt: naturalInstruction,
        status: data.status || 'started',
        lifecycle_status: data.lifecycle_status || (data.status === 'needs_approval' ? 'waiting_for_approval' : 'pending'),
        step: 1,
        current_url: normalizedTargetUrl,
        current_title: 'Connecting to Chromium browser...',
        current_action: 'Initializing Playwright session...',
        result_status: null,
        result_summary: null,
        error: null,
        has_screenshot: false,
        latest_dom: { interactive: { links: [], buttons: [], inputs: [] }, tables_count: 0 },
        pending_approval: data.pending_approval || (data.status === 'needs_approval' && data.reason ? { action: data.reason, reason: data.reason } : null),
        downloaded_files: [],
        extracted_data: [],
        subgoals: [],
        events: [
          {
            timestamp: isoNow(),
            type: 'info',
            title: 'Agent Session Initialized',
            details: { url: normalizedTargetUrl, summary: 'Launching Playwright Chromium engine' }
          }
        ],
        verified: false,
        verification_details: '',
        createdAt: isoNow(),
        updated_at: isoNow(),
      }

      // NAVIGATE IMMEDIATELY TO LIVE AGENT WORKSPACE (Issue 1)
      setActiveTask(initialTask)
      setView('workspace')

      // Record in past records
      const record = {
        id: taskId,
        url: safeUrlForRecords(normalizedTargetUrl),
        prompt: naturalInstruction,
        status: data.status === 'needs_approval' ? 'Needs approval' : 'In progress',
        createdAt: isoNow(),
        category: classification.category,
        result: data.message || 'Execution started in live workspace',
        approved,
        steps: ['Task initialized in live Agent Workspace'],
        host: hostOf(normalizedTargetUrl),
      }
      persistRecords(c => [record, ...c].slice(0, 200))
      addLog('Agent workspace started', { website: normalizedTargetUrl, prompt: naturalInstruction, requestId: taskId })

    } catch (err) {
      const detail = err.response?.data?.detail || err.response?.data?.message || err.message || 'Failed to start task.'
      setError(`Could not start agent session: ${detail}`)
    } finally {
      setBusy(false)
    }
  }

  // ── IN-SESSION HUMAN APPROVAL (Issue 6) ────────────────────────────────────
  const handleApprovalDecision = async (decision) => {
    if (!activeTask?.id || !API_BASE) return
    const taskId = activeTask.id

    try {
      const response = await axios.post(`${API_BASE}/api/automation/${taskId}/approval`, {
        approved: decision,
        reason: decision ? 'Approved via live agent workspace' : 'Rejected via live agent workspace',
        approval_request_id: activeTask.pending_approval?.approval_request_id || undefined,
      })

      const data = response.data || {}
      setActiveTask(prev => ({
        ...prev,
        status: decision ? 'running' : 'not_done',
        lifecycle_status: decision ? 'running' : 'failed',
        pending_approval: null,
        events: [
          ...(prev?.events || []),
          {
            timestamp: isoNow(),
            type: 'approval',
            title: decision ? 'Human Approval Granted' : 'Human Approval Rejected',
            details: { reason: data.message || (decision ? 'Resuming Playwright session' : 'Task cancelled by denial') }
          }
        ]
      }))
      if (!decision) fetchBackendHistory()
      addLog(decision ? 'Action approved in session' : 'Action rejected in session', {
        website: activeTask.url,
        prompt: activeTask.prompt,
        requestId: taskId
      })
    } catch (err) {
      const detail = err.response?.data?.detail || err.message
      setError(`Failed to submit approval: ${detail}`)
    }
  }

  // ── STOP ACTIVE TASK ──────────────────────────────────────────────────────
  const handleStopTask = async () => {
    if (!activeTask?.id || !API_BASE) return
    const taskId = activeTask.id
    try {
      await axios.post(`${API_BASE}/api/automation/${taskId}/stop`)
      setActiveTask(prev => ({
        ...prev,
        status: 'stopped',
        events: [
          ...(prev?.events || []),
          {
            timestamp: isoNow(),
            type: 'warning',
            title: 'Agent Stopped by User',
            details: { summary: 'Playwright browser closed and session cleaned up.' }
          }
        ]
      }))
      persistRecords(current => current.map(item =>
        item.id === taskId ? { ...item, status: 'Stopped', result: 'Stopped by user in workspace' } : item
      ))
      addLog('Agent stopped', { website: activeTask.url, prompt: activeTask.prompt, requestId: taskId })
    } catch (err) {
      // quiet
    }
  }

  const handlePauseTask = async () => {
    if (!activeTask?.id || !API_BASE) return
    try {
      await axios.post(`${API_BASE}/api/automation/${activeTask.id}/pause`)
      setActiveTask(prev => prev ? { ...prev, paused: true, status: 'paused', lifecycle_status: 'paused' } : prev)
    } catch (err) {
      setError(`Unable to pause task: ${err.response?.data?.detail || err.message}`)
    }
  }

  const handleResumeTask = async (pauseRequestId, clarificationResponse) => {
    if (!activeTask?.id || !API_BASE) return
    try {
      await axios.post(`${API_BASE}/api/automation/${activeTask.id}/resume`, {
        pause_request_id: pauseRequestId || undefined,
        clarification_response: clarificationResponse || undefined,
      })
      setActiveTask(prev => prev ? { ...prev, paused: false, manual_intervention: null, status: 'running', lifecycle_status: 'running' } : prev)
    } catch (err) {
      setError(`Unable to resume task: ${err.response?.data?.detail || err.message}`)
    }
  }

  const handleRetryTask = async (sourceTaskId) => {
    if (!sourceTaskId || !API_BASE) return
    try {
      const resp = await axios.post(`${API_BASE}/api/automation/${sourceTaskId}/retry`)
      const data = resp.data || {}
      if (data.task_id) {
        setSelectedReportId(null)
        setLoadedReport(null)
        setActiveTask({
          id: data.task_id,
          url: backendHistory.find(h => h.task_id === sourceTaskId)?.website_url || activeTask?.url || '',
          prompt: backendHistory.find(h => h.task_id === sourceTaskId)?.instruction || activeTask?.prompt || '',
          status: data.status || 'started',
          lifecycle_status: data.status === 'needs_approval' ? 'waiting_for_approval' : 'pending',
          step: 0,
          current_action: 'initializing',
          events: [],
          downloaded_files: [],
          subgoals: [],
          failed_actions: [],
          recovery_actions: [],
          startedAt: isoNow(),
        })
        setView('workspace')
        fetchBackendHistory()
      }
    } catch (err) {
      setError(`Unable to retry task: ${err.response?.data?.detail || err.message}`)
    }
  }

  const handleOpenReport = async (taskId) => {
    if (!taskId) return
    setSelectedReportId(taskId)
    setView('reports')
    if (!API_BASE) return
    try {
      const resp = await axios.get(`${API_BASE}/api/automation/${taskId}/report`)
      if (resp.data) setLoadedReport(resp.data)
    } catch {
      if (activeTask?.id === taskId && activeTask?.final_report) setLoadedReport(activeTask.final_report)
    }
  }

  const handleRunLlmDiag = async () => {
    if (!API_BASE) return
    setLlmDiagBusy(true)
    try {
      const resp = await axios.get(`${API_BASE}/api/llm/diagnostic`, { timeout: 15000 })
      setLlmDiag(resp.data)
    } catch (err) {
      setLlmDiag({ ok: false, error: err.response?.data?.detail || err.message })
    } finally {
      setLlmDiagBusy(false)
    }
  }

  const aggregatedDownloads = useMemo(() => {
    const out = []
    const seenKeys = new Set()
    const collectFrom = (tid, urlVal, files) => {
      ;(files || []).forEach((f, idx) => {
        const fname = typeof f === 'string' ? f.split(/[\\/]/).pop() : (f.filename || f.name || `artifact_${idx + 1}`)
        const key = `${tid}:${fname}`
        if (!tid || !fname || seenKeys.has(key)) return
        seenKeys.add(key)
        out.push({ taskId: tid, url: urlVal, filename: fname, size_bytes: f.size_bytes || 0, path: f.path || '' })
      })
    }
    if (activeTask) collectFrom(activeTask.id, activeTask.url, activeTask.downloaded_files)
    backendHistory.forEach(item => collectFrom(item.task_id, item.website_url, item.downloaded_files))
    return out
  }, [activeTask, backendHistory])

  const removeRecord = id => {
    persistRecords(current => current.filter(item => item.id !== id))
    if (selectedId === id) setSelectedId(null)
    addLog('Task record deleted', { detail: `Record ${id} was removed from task records.` })
  }
  const clearRecords = () => {
    persistRecords([])
    setSelectedId(null)
    addLog('Task records cleared', { detail: 'All saved task records were cleared.' })
  }

  if (authChecking) {
    return (
      <main className="auth-shell" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <LoaderCircle className="spin" size={28} />
      </main>
    )
  }

  if (!user) return <AuthScreen onAuthenticated={authenticate} />

  const isTaskRunning = activeTask && ['started', 'running', 'in_progress', 'needs_approval', 'paused', 'waiting_manual_auth', 'waiting_for_manual_auth', 'waiting_clarification'].includes(activeTask.status)

  return (
    <div className="app-shell">
      {/* ── SIDEBAR NAVIGATION ────────────────────────────────────────── */}
      <aside className={`sidebar ${mobileMenu ? 'open' : ''}`}>
        <div className="brand-row">
          <div className="brand-mark"><Link2 size={18} /></div>
          <div className="brand-copy">
            <strong>JARVIS</strong>
            <span>Autonomous AI Browser Agent</span>
          </div>
          <button className="icon-button mobile-close" onClick={() => setMobileMenu(false)} aria-label="Close menu">
            <X size={18} />
          </button>
        </div>

        <div className="side-label">CORE</div>
        <button className={`nav-item ${view === 'dashboard' ? 'active' : ''}`} onClick={() => { setView('dashboard'); setMobileMenu(false) }}>
          <LayoutDashboard size={17} /><span>Dashboard</span>
        </button>
        <button className={`nav-item ${view === 'console' ? 'active' : ''}`} onClick={() => { setView('console'); setMobileMenu(false) }}>
          <Plus size={17} /><span>New Task</span>
        </button>
        <button className={`nav-item ${view === 'workspace' ? 'active' : ''}`} onClick={() => { setView('workspace'); setMobileMenu(false) }}>
          <Monitor size={17} /><span>Live Execution</span>
          {activeTask && (isTaskRunning ? <span className="live-dot-pulse" title="Live task running" /> : <b>Active</b>)}
        </button>

        <div className="side-label nav-section-divider">MONITORING</div>
        <button className={`nav-item ${view === 'observation' ? 'active' : ''}`} onClick={() => { setView('observation'); setMobileMenu(false) }}>
          <Code size={17} /><span>Browser Observation</span>
        </button>
        <button className={`nav-item ${view === 'actions' ? 'active' : ''}`} onClick={() => { setView('actions'); setMobileMenu(false) }}>
          <Activity size={17} /><span>Action History</span>
        </button>
        <button className={`nav-item ${view === 'approvals' ? 'active' : ''}`} onClick={() => { setView('approvals'); setMobileMenu(false) }}>
          <ShieldCheck size={17} /><span>Approval Center</span>
          <b>{(activeTask?.status === 'needs_approval' || activeTask?.manual_intervention) ? 1 : approvals.length}</b>
        </button>

        <div className="side-label nav-section-divider">ARTIFACTS &amp; SYSTEM</div>
        <button className={`nav-item ${view === 'reports' ? 'active' : ''}`} onClick={() => { if (activeTask?.id && selectedReportId !== activeTask.id && !loadedReport) handleOpenReport(activeTask.id); else if (activeTask?.id && !selectedReportId) handleOpenReport(activeTask.id); else setView('reports'); setMobileMenu(false) }}>
          <ListChecks size={17} /><span>Task Reports</span>
        </button>
        <button className={`nav-item ${view === 'downloads' ? 'active' : ''}`} onClick={() => { setView('downloads'); setMobileMenu(false) }}>
          <Download size={17} /><span>Downloaded Files</span>
          <b>{aggregatedDownloads.length}</b>
        </button>
        <button className={`nav-item ${view === 'records' ? 'active' : ''}`} onClick={() => { setView('records'); setMobileMenu(false) }}>
          <History size={17} /><span>Task History</span>
          <b>{backendHistory.length || records.length}</b>
        </button>
        <button className={`nav-item ${view === 'settings' ? 'active' : ''}`} onClick={() => { setView('settings'); setMobileMenu(false) }}>
          <Settings size={17} /><span>Settings</span>
        </button>

        <div className="sidebar-bottom">
          <div className="runtime-mini">
            <div className="runtime-mini-head">
              <Bot size={16} />
              <span>RUNTIME</span>
              <i className={backendHealthy ? 'online' : ''} />
            </div>
            <strong>{backendHealthy ? 'Playwright Connected' : 'Runtime Offline'}</strong>
            <p>{backendHealthy ? 'Local Chromium execution active' : API_BASE ? 'Probing backend at ' + API_BASE : 'Connect VITE_AUTOMATION_API_URL'}</p>
          </div>
          <div className="account-mini">
            <div className="user-avatar">{user.name.slice(0, 1).toUpperCase()}</div>
            <div className="account-copy">
              <strong>{user.name}</strong>
              <span>{user.email}</span>
            </div>
            <button className="icon-button logout-small" onClick={logout} title="Sign out">
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </aside>

      {mobileMenu && <button className="mobile-scrim" onClick={() => setMobileMenu(false)} aria-label="Close navigation" />}

      {/* ── MAIN AREA ─────────────────────────────────────────────────── */}
      <main className="main-area">
        <header className="topbar">
          <div className="topbar-leading">
            <button className="icon-button mobile-menu" onClick={() => setMobileMenu(true)} aria-label="Open navigation">
              <Menu size={19} />
            </button>
            <div className="crumb">
              JARVIS <ChevronRight size={14} />{' '}
              <strong>
                {{
                  dashboard: 'Dashboard',
                  console: 'New Task',
                  workspace: 'Live Execution',
                  observation: 'Browser Observation',
                  actions: 'Action History',
                  approvals: 'Approval Center',
                  reports: 'Task Reports',
                  downloads: 'Downloaded Files',
                  records: 'Task History',
                  settings: 'Settings',
                }[view] || 'New Task'}
              </strong>
            </div>
          </div>
          <div className="topbar-trailing">
            <span className={`runtime-badge ${backendHealthy ? 'connected' : ''}`}>
              <i />
              {backendHealthy ? 'Playwright Chromium Connected' : 'Backend Offline'}
            </span>
            <div className="top-user">
              <div className="user-avatar small">{user.name.slice(0, 1).toUpperCase()}</div>
              <span>{user.name}</span>
              <button className="icon-button" onClick={logout} aria-label="Sign out" title="Sign out">
                <LogOut size={16} />
              </button>
            </div>
          </div>
        </header>

        <div className="page-content">
          {/* ════════════ VIEW 0: DASHBOARD ═════════════════════════════ */}
          {view === 'dashboard' && (
            <>
              <section className="page-heading">
                <div>
                  <div className="eyebrow"><span /> JARVIS COMMAND OVERVIEW</div>
                  <h1>Autonomous Agent Dashboard</h1>
                  <p>Real-time system health, verified task metrics, downloads, and recent executions.</p>
                </div>
                <button className="button primary" onClick={() => setView('console')}>
                  <Plus size={16} /> Launch New Task
                </button>
              </section>

              <div className="kpi-grid">
                <div className="kpi-card">
                  <span className="kpi-label">Runtime</span>
                  <strong className="kpi-value">{backendHealthy ? 'Online' : 'Offline'}</strong>
                  <span className="kpi-sub">{healthData?.llm_provider || 'groq'} · {healthData?.groq_model || 'openai/gpt-oss-120b'}</span>
                </div>
                <div className="kpi-card">
                  <span className="kpi-label">Completed Runs</span>
                  <strong className="kpi-value">
                    {backendHistory.filter(t => t.lifecycle_status === 'completed' || t.status === 'completed').length}
                  </strong>
                  <span className="kpi-sub">Verified across {backendHistory.length} recorded runs</span>
                </div>
                <div className="kpi-card">
                  <span className="kpi-label">Verified Downloads</span>
                  <strong className="kpi-value">{aggregatedDownloads.length}</strong>
                  <span className="kpi-sub">Task-isolated nonzero artifacts</span>
                </div>
                <div className="kpi-card">
                  <span className="kpi-label">Attention Needed</span>
                  <strong className="kpi-value">
                    {(activeTask?.pending_approval || activeTask?.manual_intervention) ? 1 : 0}
                  </strong>
                  <span className="kpi-sub">Approvals or manual auth waits</span>
                </div>
              </div>

              <section className="panel list-panel">
                <div className="list-toolbar">
                  <div>
                    <h2>Recent Executions</h2>
                    <p>Persistent execution runs loaded directly from backend storage</p>
                  </div>
                  <button className="button secondary small" onClick={fetchBackendHistory}>
                    <RefreshCw size={14} /> Refresh
                  </button>
                </div>
                {backendHistory.length === 0 ? (
                  <div className="empty-state">
                    <div><Bot size={23} /></div>
                    <strong>No executed tasks recorded yet</strong>
                    <p>Start a new task to watch JARVIS inspect real websites in visible Chromium.</p>
                  </div>
                ) : (
                  <div className="record-table">
                    <div className="record-table-head">
                      <span>WEBSITE</span>
                      <span>INSTRUCTION</span>
                      <span>UPDATED</span>
                      <span>STATUS</span>
                      <span />
                    </div>
                    {backendHistory.slice(0, 8).map(item => (
                      <button
                        key={item.task_id}
                        className="record-row"
                        onClick={() => handleOpenReport(item.task_id)}
                      >
                        <span className="record-website"><Globe2 size={15} /><strong>{item.website_url}</strong></span>
                        <span className="record-prompt">{item.instruction}</span>
                        <span className="record-date">{formatDate(item.updated_at || item.started_at)}</span>
                        <span><StatusPill status={item.lifecycle_status || item.status} /></span>
                        <ChevronRight size={16} />
                      </button>
                    ))}
                  </div>
                )}
              </section>
            </>
          )}

          {/* ════════════ VIEW 1: TASK CONSOLE ══════════════════════════ */}
          {view === 'console' && (
            <>
              <section className="page-heading">
                <div>
                  <div className="eyebrow"><span /> AUTONOMOUS BROWSER ASSISTANT</div>
                  <h1>What would you like JARVIS to do?</h1>
                  <p>Enter any website and natural-language instruction. JARVIS executes it in visible Playwright Chromium with real-time visual feedback.</p>
                </div>
                <div className="trust-chip"><ShieldCheck size={16} /> Human In The Loop</div>
              </section>

              <div className="console-grid">
                <section className="panel task-panel">
                  <div className="panel-head">
                    <div className="panel-icon"><Globe2 size={19} /></div>
                    <div>
                      <h2>Create a browser task</h2>
                      <p>Website and natural-language instruction</p>
                    </div>
                    <span className="step-tag">NEW REQUEST</span>
                  </div>
                  <form onSubmit={e => { e.preventDefault(); if (!busy) startAgentTask(true) }}>
                    <div className="panel-body">
                      <Field label="Website link" hint="Enter any public or authenticated website URL (HTTP and HTTPS supported).">
                        <div className="input-with-icon">
                          <Link2 size={17} />
                          <input
                            type="url"
                            value={url}
                            onChange={event => { setUrl(event.target.value); setError('') }}
                            placeholder="https://en.wikipedia.org, https://github.com, or any website URL..."
                            required
                          />
                        </div>
                      </Field>

                      <div className="prompt-topline">
                        <span className="field-label">What should the agent do?</span>
                        <span className="optional-label">NATURAL LANGUAGE</span>
                      </div>
                      <div className="prompt-box">
                        <textarea
                          value={prompt}
                          onChange={event => setPrompt(event.target.value)}
                          maxLength={1600}
                          rows={5}
                          placeholder="Example: Search for Playwright documentation and summarize the key features."
                          required
                        />
                        <div className="prompt-bottom">
                          <span><Sparkles size={14} /> Clear instructions work best</span>
                          <span>{prompt.length}/1600</span>
                        </div>
                      </div>

                      <div className="credential-inline">
                        <div className="credential-inline-icon"><LockKeyhole size={16} /></div>
                        <div>
                          <strong>Website sign-in details</strong>
                          <small>
                            {credentials.noLogin
                              ? 'No sign-in required for this request'
                              : credentials.username || credentials.password
                              ? 'Credentials added for this session · never stored in records'
                              : 'Optional · only needed for sites that require login'}
                          </small>
                        </div>
                        <button type="button" className="button subtle" onClick={() => setCredentialModal(true)}>
                          {credentials.noLogin || credentials.username || credentials.password ? 'Edit details' : 'Add details'}
                        </button>
                      </div>

                      <div className="example-section">
                        <div className="example-title">TRY AN EXAMPLE <span>Select to fill prompt</span></div>
                        <div className="example-list">
                          {examples.map((example, index) => (
                            <button
                              type="button"
                              key={index}
                              onClick={() => { setPrompt(example); setError('') }}
                            >
                              {example}
                              <ArrowUpRight size={14} />
                            </button>
                          ))}
                        </div>
                      </div>

                      {error && <div className="alert alert-error"><AlertCircle size={16} />{error}</div>}
                      {notice && <div className="alert alert-info"><CheckCircle2 size={16} />{notice}</div>}

                      <div className="submit-bar">
                        <div className="submit-note">
                          <ShieldCheck size={16} />
                          <span>Visible Playwright Chromium launches immediately upon confirmation.</span>
                        </div>
                        <button type="submit" className="button primary" disabled={busy}>
                          {busy ? (
                            <><LoaderCircle size={16} className="spin" /> Launching agent...</>
                          ) : (
                            <>Review & Start Agent <ArrowRight size={16} /></>
                          )}
                        </button>
                      </div>
                    </div>
                  </form>
                </section>

                <aside className="side-panels">
                  <section className="panel runtime-panel">
                    <div className="runtime-panel-head">
                      <div className="panel-icon purple"><Bot size={18} /></div>
                      <div>
                        <h3>Automation Runtime</h3>
                        <p>Playwright Browser Service</p>
                      </div>
                    </div>
                    <div className={`runtime-state ${backendHealthy ? 'ready' : 'offline'}`}>
                      <i />
                      {backendHealthy ? 'Playwright Backend Connected' : 'Backend Not Reachable'}
                    </div>
                    <p>
                      {backendHealthy
                        ? `Live backend healthy at ${API_BASE}. Visible desktop Chromium active.`
                        : `Probing backend at ${API_BASE || 'http://localhost:8000'}. Make sure FastAPI is running.`}
                    </p>
                    {activeTask && (
                      <button
                        className="button secondary small"
                        style={{ width: '100%', marginTop: '10px' }}
                        onClick={() => setView('workspace')}
                      >
                        <Monitor size={14} /> Resume Active Workspace
                      </button>
                    )}
                  </section>

                  <section className="panel safety-panel">
                    <div className="side-title">
                      <ShieldCheck size={17} />
                      <div>
                        <strong>Safety Guarantees</strong>
                        <small>Strict separation & validation</small>
                      </div>
                    </div>
                    <div className="safety-item"><CheckCircle2 size={16} /><span>URL and instruction strictly separated</span></div>
                    <div className="safety-item"><CheckCircle2 size={16} /><span>Observe-Reason-Validate-Act-Verify loop</span></div>
                    <div className="safety-item"><CheckCircle2 size={16} /><span>In-session human approval for irreversible actions</span></div>
                    <div className="safety-item"><CheckCircle2 size={16} /><span>Intent-specific outcome verification</span></div>
                  </section>
                </aside>
              </div>
            </>
          )}

          {/* ════════════ VIEW 2: LIVE AGENT WORKSPACE (Issue 1 & 7) ═══════ */}
          {view === 'workspace' && !activeTask && (
            <section className="panel">
              <div className="empty-state">
                <div><Monitor size={24} /></div>
                <strong>No active execution session</strong>
                <p>Start a browser task from New Task or inspect historical reports in Task History.</p>
                <button className="button primary small" onClick={() => setView('console')}>
                  <Plus size={14} /> Create New Task
                </button>
              </div>
            </section>
          )}
          {view === 'workspace' && activeTask && (
            <AgentWorkspace
              task={activeTask}
              maxSteps={healthData?.max_steps || 25}
              onStop={handleStopTask}
              onPause={handlePauseTask}
              onResume={handleResumeTask}
              onRetry={handleRetryTask}
              onOpenReport={handleOpenReport}
              onApprovalDecision={handleApprovalDecision}
              onTaskPatch={patch => setActiveTask(prev => prev ? { ...prev, ...patch } : prev)}
              onNewTask={() => setView('console')}
              onViewRecords={() => setView('records')}
            />
          )}

          {/* ════════════ VIEW 3B: BROWSER OBSERVATION ═════════════════════ */}
          {view === 'observation' && (
            <>
              <section className="page-heading compact">
                <div>
                  <div className="eyebrow"><span /> DOM &amp; LAYOUT EXTRACTION</div>
                  <h1>Browser Observation</h1>
                  <p>Live extracted interactive elements, viewport zones, tables, modals, and visited URLs.</p>
                </div>
              </section>
              {!activeTask ? (
                <section className="panel"><div className="empty-state"><div><Code size={22} /></div><strong>No active DOM snapshot</strong><p>Start a task to observe extracted interactive elements and viewport geometry.</p></div></section>
              ) : (
                <section className="panel" style={{ padding: '18px' }}>
                  <div className="ws-meta-row" style={{ marginBottom: '12px' }}>
                    <span className="ws-label">OBSERVED URL</span>
                    <strong>{activeTask.current_url || activeTask.url}</strong>
                  </div>
                  {(activeTask.visited_urls || []).length > 0 && (
                    <div className="report-section">
                      <h3>Visited URLs ({activeTask.visited_urls.length})</h3>
                      <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '13px' }}>
                        {activeTask.visited_urls.map((u, idx) => <li key={idx}>{u}</li>)}
                      </ul>
                    </div>
                  )}
                  <div className="report-section">
                    <h3>Interactive Elements ({(activeTask.latest_dom?.elements || []).length})</h3>
                    {(activeTask.latest_dom?.elements || []).length === 0 ? (
                      <p style={{ color: '#64748b', fontSize: '13px' }}>No interactive elements extracted yet.</p>
                    ) : (
                      <div style={{ display: 'grid', gap: '8px', maxHeight: '420px', overflowY: 'auto' }}>
                        {activeTask.latest_dom.elements.slice(0, 60).map((el, i) => (
                          <div key={i} className="dom-item-row">
                            <div className="dom-item-info">
                              <span className="dom-item-tag">{el.id || el.tag}</span>
                              <span className="dom-item-txt">{el.text || el.label || el.placeholder || el.aria_label || el.name || '(no label)'}</span>
                            </div>
                            <div style={{ display: 'flex', gap: '4px', alignItems: 'center' }}>
                              {el.viewport_zone && <span className="subgoal-badge">{el.viewport_zone}</span>}
                              {el.in_viewport === false && <span className="subgoal-badge blocked">offscreen</span>}
                              {(el.duplicate_count || 0) > 1 && <span className="subgoal-badge">dup x{el.duplicate_count}</span>}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </section>
              )}
            </>
          )}

          {/* ════════════ VIEW 3C: ACTION HISTORY ══════════════════════════ */}
          {view === 'actions' && (
            <>
              <section className="page-heading compact">
                <div>
                  <div className="eyebrow"><span /> EXECUTION &amp; RECOVERY TRACE</div>
                  <h1>Action History</h1>
                  <p>Real execution actions, detected failure classifications, automatic recoveries, and SSE events.</p>
                </div>
              </section>
              <section className="panel" style={{ padding: '18px' }}>
                {!activeTask ? (
                  <div className="empty-state"><div><Activity size={22} /></div><strong>No active action trace</strong><p>Start or select a task to inspect step actions, failures, and recoveries.</p></div>
                ) : (
                  <>
                    {(activeTask.failed_actions || []).length > 0 && (
                      <div className="report-section">
                        <h3>Failed Actions &amp; Classified Causes ({activeTask.failed_actions.length})</h3>
                        {activeTask.failed_actions.map((fl, idx) => (
                          <div key={idx} className="subgoal-row blocked" style={{ marginBottom: '6px' }}>
                            <div><strong>[{fl.category}]</strong> {fl.action} ({fl.target}) — {fl.reason}</div>
                          </div>
                        ))}
                      </div>
                    )}
                    {(activeTask.recovery_actions || []).length > 0 && (
                      <div className="report-section">
                        <h3>Recovery Actions ({activeTask.recovery_actions.length})</h3>
                        {activeTask.recovery_actions.map((rc, idx) => (
                          <div key={idx} className="subgoal-row completed" style={{ marginBottom: '6px' }}>
                            <div>Recovery <code>{rc.recovery_action}</code> after <strong>{rc.failure_category}</strong></div>
                            <span className="subgoal-badge completed">{rc.success ? 'ok' : 'failed'}</span>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="report-section">
                      <h3>Real-Time Event Stream ({(activeTask.events || []).length})</h3>
                      <div style={{ display: 'grid', gap: '6px', maxHeight: '420px', overflowY: 'auto' }}>
                        {(activeTask.events || []).map((ev, idx) => (
                          <div key={idx} className="subgoal-row">
                            <div>
                              <strong>{ev.title}</strong>
                              {ev.details?.reason && <div style={{ color: '#475569' }}>{ev.details.reason}</div>}
                            </div>
                            <span className="subgoal-badge">{ev.type}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </>
                )}
              </section>
            </>
          )}

          {/* ════════════ VIEW 3D: TASK REPORTS ════════════════════════════ */}
          {view === 'reports' && (
            <>
              <section className="page-heading compact">
                <div>
                  <div className="eyebrow"><span /> GROUNDED TASK REPORT</div>
                  <h1>Task Reports</h1>
                  <p>Truthful verification report built from executed browser observations and artifacts.</p>
                </div>
                <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                  {backendHistory.length > 0 && (
                    <select
                      className="ws-clarify-input"
                      style={{ width: 'auto', minWidth: '220px' }}
                      value={loadedReport?.run_id || selectedReportId || activeTask?.id || ''}
                      onChange={e => e.target.value && handleOpenReport(e.target.value)}
                      aria-label="Select task report"
                    >
                      <option value="">Select task report...</option>
                      {backendHistory.slice(0, 30).map(h => (
                        <option key={h.task_id} value={h.task_id}>
                          {h.task_id} — {(h.instruction || h.website_url || '').slice(0, 42)}
                        </option>
                      ))}
                    </select>
                  )}
                  {(loadedReport?.run_id || selectedReportId || activeTask?.id) && (
                    <a
                      className="button primary"
                      href={`${API_BASE}/api/automation/${loadedReport?.run_id || selectedReportId || activeTask?.id}/report?format=markdown`}
                      download={`jarvis_report_${loadedReport?.run_id || selectedReportId || activeTask?.id}.md`}
                    >
                      <Download size={16} /> Export Markdown (.md)
                    </a>
                  )}
                </div>
              </section>
              {(() => {
                const rep = loadedReport || activeTask?.final_report
                if (!rep) {
                  return (
                    <section className="panel">
                      <div className="empty-state">
                        <div><ListChecks size={22} /></div>
                        <strong>No report selected</strong>
                        <p>Run a task or pick any historical task from Task History or Dashboard to view its verified report.</p>
                      </div>
                    </section>
                  )
                }
                return (
                  <section className="panel" style={{ padding: '18px' }}>
                    <div className="report-section">
                      <h3>Task Overview — <code>{rep.run_id}</code></h3>
                      <p><strong>Instruction:</strong> {rep.instruction}</p>
                      <p><strong>Summary:</strong> {rep.summary || 'Pending / in progress'}</p>
                      <StatusPill status={rep.lifecycle_status || rep.status} />
                    </div>
                    <div className="report-section">
                      <h3>Websites Visited ({(rep.websites_visited || []).length})</h3>
                      <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '13px' }}>
                        {(rep.websites_visited || []).map((u, i) => <li key={i}>{u}</li>)}
                      </ul>
                    </div>
                    <div className="report-section">
                      <h3>Subgoals Completed ({(rep.subgoals_completed || []).length})</h3>
                      {(rep.subgoals_completed || []).length === 0 ? <p style={{ fontSize: '13px', color: '#64748b' }}>None verified yet.</p> : (
                        <div className="subgoal-list">
                          {rep.subgoals_completed.map((sg, i) => (
                            <div key={i} className="subgoal-row completed">
                              <span><strong>{sg.id}:</strong> {sg.description} ({sg.verification_evidence || 'verified'})</span>
                              <span className="subgoal-badge completed">done</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                    <div className="report-section">
                      <h3>Verification Evidence &amp; Limitations</h3>
                      {(Array.isArray(rep.verification_evidence) ? rep.verification_evidence : (rep.verification_evidence ? [String(rep.verification_evidence)] : [])).map((ev, i) => <div key={i} style={{ fontSize: '13px', marginBottom: '4px' }}>• {ev}</div>)}
                      {(rep.limitations || []).map((lim, i) => <div key={i} style={{ fontSize: '13px', color: '#b91c1c', marginTop: '4px' }}>⚠ {lim}</div>)}
                    </div>
                  </section>
                )
              })()}
            </>
          )}

          {/* ════════════ VIEW 3E: DOWNLOADED FILES ════════════════════════ */}
          {view === 'downloads' && (
            <>
              <section className="page-heading compact">
                <div>
                  <div className="eyebrow"><span /> VERIFIED DISK ARTIFACTS</div>
                  <h1>Downloaded Files</h1>
                  <p>Real files downloaded by JARVIS, strictly isolated per task ID.</p>
                </div>
              </section>
              <section className="panel list-panel">
                {aggregatedDownloads.length === 0 ? (
                  <div className="empty-state">
                    <div><Download size={22} /></div>
                    <strong>No verified downloads yet</strong>
                    <p>When JARVIS downloads and verifies a nonzero file on disk, it appears here.</p>
                  </div>
                ) : (
                  <div style={{ padding: '16px', display: 'grid', gap: '10px' }}>
                    {aggregatedDownloads.map((item, idx) => (
                      <div key={idx} className="ws-file-item">
                        <FileText size={16} className="file-icon" />
                        <div className="file-info">
                          <strong>{item.filename}</strong>
                          <small>Task: <code>{item.taskId}</code> · {item.size_bytes} bytes · {item.url}</small>
                        </div>
                        <a
                          href={`${API_BASE}/api/automation/${item.taskId}/download/${encodeURIComponent(item.filename)}`}
                          className="button subtle small ws-dl-btn"
                          download={item.filename}
                        >
                          <Download size={13} /> Download
                        </a>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </>
          )}

          {/* ════════════ VIEW 3F: SETTINGS ════════════════════════════════ */}
          {view === 'settings' && (
            <>
              <section className="page-heading compact">
                <div>
                  <div className="eyebrow"><span /> RUNTIME CONFIGURATION</div>
                  <h1>Settings</h1>
                  <p>Non-secret runtime parameters reported by the JARVIS backend. API keys are never exposed.</p>
                </div>
                <button className="button secondary small" onClick={handleRunLlmDiag} disabled={llmDiagBusy}>
                  {llmDiagBusy ? <LoaderCircle size={14} className="spin" /> : <Zap size={14} />}
                  Test Groq Connection
                </button>
              </section>
              <section className="panel" style={{ padding: '18px' }}>
                <div className="settings-grid">
                  <div className="setting-item"><label>LLM PROVIDER</label><strong>{healthData?.llm_provider || 'groq'}</strong></div>
                  <div className="setting-item"><label>PRIMARY MODEL</label><strong>{healthData?.groq_model || 'openai/gpt-oss-120b'}</strong></div>
                  <div className="setting-item"><label>API KEY CONFIGURED</label><strong>{healthData?.llm_key_set ? 'Configured (Hidden)' : 'Missing'}</strong></div>
                  <div className="setting-item"><label>VISIBLE CHROMIUM</label><strong>{healthData ? (!healthData.browser_headless ? 'Enabled (Visible)' : 'Headless') : 'Unknown'}</strong></div>
                  <div className="setting-item"><label>MAX STEPS PER TASK</label><strong>{healthData?.max_steps ?? 25}</strong></div>
                  <div className="setting-item"><label>MANUAL AUTH TIMEOUT</label><strong>{healthData?.manual_auth_timeout_seconds ?? 300}s</strong></div>
                </div>
                {llmDiag && (() => {
                  const diagOk = Boolean(llmDiag.connected ?? llmDiag.ok)
                  return (
                    <div className={`alert ${diagOk ? 'alert-info' : 'alert-error'}`} style={{ marginTop: '14px' }}>
                      {diagOk
                        ? `Groq Connected (${llmDiag.provider || 'groq'} · ${llmDiag.model || ''}, ${llmDiag.latency_ms ?? '?'}ms)`
                        : `Groq Diagnostic Error: ${llmDiag.error || (!llmDiag.key_configured ? 'API key missing' : 'Connection failed')}`}
                    </div>
                  )
                })()}
              </section>
            </>
          )}

          {/* ════════════ VIEW 3: PAST RECORDS ═══════════════════════════ */}
          {view === 'records' && (
            <>
              <section className="page-heading compact">
                <div>
                  <div className="eyebrow"><span /> YOUR TASK HISTORY</div>
                  <h1>Task History</h1>
                  <p>Persistent execution runs and local requests. Credentials are never stored.</p>
                </div>
                <button className="button primary" onClick={() => setView('console')}>
                  <Plus size={16} /> New task
                </button>
              </section>

              <section className="panel list-panel">
                <div className="list-toolbar">
                  <div>
                    <h2>Task records</h2>
                    <p>{backendHistory.length > 0 ? `${backendHistory.length} recorded run${backendHistory.length === 1 ? '' : 's'}` : `${records.length} saved request${records.length === 1 ? '' : 's'}`}</p>
                  </div>
                  <div className="toolbar-actions">
                    <button className="button secondary small" onClick={fetchBackendHistory}>
                      <RefreshCw size={14} /> Refresh
                    </button>
                    <div className="search-box">
                      <Search size={16} />
                      <input
                        value={search}
                        onChange={e => setSearch(e.target.value)}
                        placeholder="Search website or prompt"
                      />
                    </div>
                    <button
                      className="button secondary small"
                      onClick={clearRecords}
                      disabled={!records.length}
                    >
                      <Trash2 size={14} /> Clear records
                    </button>
                  </div>
                </div>

                  {records.length === 0 && backendHistory.length === 0 ? (
                  <div className="empty-state">
                    <div><FileText size={23} /></div>
                    <strong>No past records yet</strong>
                    <p>Submitted website tasks will appear here, safely decoupled from login credentials.</p>
                  </div>
                ) : (
                  <div className="record-table">
                    <div className="record-table-head">
                      <span>WEBSITE LINK</span>
                      <span>PROMPT / INSTRUCTION</span>
                      <span>CREATED</span>
                      <span>STATUS</span>
                      <span />
                    </div>
                    {(backendHistory.length > 0
                      ? backendHistory.filter(r => `${r.website_url || ''} ${r.instruction || ''} ${r.status || ''}`.toLowerCase().includes(search.toLowerCase()))
                      : filteredRecords
                    ).map(rec => {
                      const rid = rec.task_id || rec.id
                      const rurl = rec.website_url || rec.url
                      const rprompt = rec.instruction || rec.prompt
                      const rdate = rec.updated_at || rec.started_at || rec.createdAt
                      const rstatus = rec.lifecycle_status || rec.status
                      return (
                        <button
                          key={rid}
                          className={`record-row ${selectedId === rid ? 'selected' : ''}`}
                          onClick={() => setSelectedId(selectedId === rid ? null : rid)}
                        >
                          <span className="record-website"><Globe2 size={15} /><strong>{rurl}</strong></span>
                          <span className="record-prompt">{rprompt}</span>
                          <span className="record-date">{formatDate(rdate)}</span>
                          <span><StatusPill status={rstatus} /></span>
                          <ChevronRight size={16} />
                        </button>
                      )
                    })}
                  </div>
                )}

                {(() => {
                  const chosen = backendHistory.find(h => h.task_id === selectedId) || selectedRecord
                  if (!chosen) return null
                  const cid = chosen.task_id || chosen.id
                  const curl = chosen.website_url || chosen.url
                  const cprompt = chosen.instruction || chosen.prompt
                  const cstatus = chosen.lifecycle_status || chosen.status
                  const csummary = chosen.result_summary || chosen.result
                  const isTerminal = ['completed', 'failed', 'stopped', 'cancelled', 'blocked', 'not_done', 'invalid'].includes(String(chosen.status || cstatus).toLowerCase())
                  return (
                    <div className="record-expanded">
                      <div className="expanded-heading">
                        <div>
                          <span>TASK {cid}</span>
                          <h3>Execution Details</h3>
                        </div>
                        <StatusPill status={cstatus} />
                      </div>
                      <div className="expanded-field">
                        <label>WEBSITE LINK</label>
                        <a href={cleanUrl(curl)} target="_blank" rel="noreferrer">
                          {curl} <ArrowUpRight size={13} />
                        </a>
                      </div>
                      <div className="expanded-field">
                        <label>INSTRUCTION</label>
                        <p>{cprompt}</p>
                      </div>
                      {!chosen.browser_resumable && (
                        <div className="alert alert-info" style={{ marginBottom: '10px' }}>
                          Browser session closed or ended — historical sessions cannot be reattached directly, but you can start a safe retry in a fresh browser.
                        </div>
                      )}
                      {csummary && (
                        <div className="record-result">
                          <Info size={15} />
                          <span>{csummary}</span>
                        </div>
                      )}
                      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '10px' }}>
                        <button className="button primary small" onClick={() => handleOpenReport(cid)}>
                          <ListChecks size={14} /> Open Report
                        </button>
                        {isTerminal && (
                          <button className="button secondary small" onClick={() => handleRetryTask(cid)}>
                            <RotateCcw size={14} /> Retry Safe Task
                          </button>
                        )}
                        {selectedRecord && (
                          <button className="button danger-ghost small" onClick={() => removeRecord(cid)}>
                            <Trash2 size={14} /> Delete Local Record
                          </button>
                        )}
                      </div>
                    </div>
                  )
                })()}
              </section>
            </>
          )}

          {/* ════════════ VIEW 4: APPROVALS ══════════════════════════════ */}
          {view === 'approvals' && (
            <>
              <section className="page-heading compact">
                <div>
                  <div className="eyebrow"><span /> HUMAN-IN-THE-LOOP QUEUE</div>
                  <h1>Approval Center</h1>
                  <p>Pending consequential approvals and manual authentication interventions.</p>
                </div>
              </section>

              <section className="panel list-panel">
                {(activeTask?.status === 'needs_approval' || activeTask?.manual_intervention) ? (
                  <div className="approval-queue" style={{ padding: '20px' }}>
                    <article className="approval-card">
                      <div className="approval-card-top">
                        <span className="approval-mark"><ShieldCheck size={18} /></span>
                        <div className="approval-card-main">
                          <strong>{activeTask.manual_intervention ? 'Manual Verification Required' : 'Consequential Action Approval'}</strong>
                          <small>{activeTask.id}</small>
                        </div>
                        <StatusPill status={activeTask.lifecycle_status || activeTask.status} />
                      </div>
                      <div className="approval-detail">
                        <label>TARGET SITE</label>
                        <a href={cleanUrl(activeTask.current_url || activeTask.url)} target="_blank" rel="noreferrer">
                          {activeTask.current_url || activeTask.url} <ArrowUpRight size={13} />
                        </a>
                      </div>
                      <div className="approval-detail">
                        <label>INSTRUCTION</label>
                        <p>{activeTask.prompt}</p>
                      </div>
                      <div className="approval-reason">
                        <AlertTriangle size={16} />
                        <span>{activeTask.manual_intervention?.reason || activeTask.pending_approval?.reason || 'Action paused for human confirmation.'}</span>
                      </div>
                      <div className="approval-actions">
                        <button className="button primary" onClick={() => setView('workspace')}>
                          <Monitor size={15} /> Open Live Execution to Respond
                        </button>
                      </div>
                    </article>
                  </div>
                ) : (
                  <div className="empty-state">
                    <div><ShieldCheck size={23} /></div>
                    <strong>No tasks waiting in Approval Center</strong>
                    <p>Consequential actions or CAPTCHA/MFA pauses will appear here and in Live Execution.</p>
                  </div>
                )}
              </section>
            </>
          )}

          <footer className="app-footer">
            <span>© 2026 JARVIS</span>
            <span><span className="footer-status" /> Your Autonomous AI Browser Assistant</span>
            <span>Credentials strictly separated from URL & records</span>
          </footer>
        </div>
      </main>

      <CredentialModal
        open={credentialModal}
        onClose={() => setCredentialModal(false)}
        onSave={setCredentials}
      />
    </div>
  )
}

export default App

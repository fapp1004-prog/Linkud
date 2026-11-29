import { SignalsContext, useLoad, useRoute } from './lib.js'
import { api } from './api.js'
import Overview from './pages/Overview.jsx'
import Records from './pages/Records.jsx'
import Evaluation from './pages/Evaluation.jsx'

const NAV = [
  { to: '/', cmd: '/status', label: '검사 현황', page: Overview },
  { to: '/records', cmd: '/records', label: '기록', page: Records },
  { to: '/eval', cmd: '/eval', label: '평가 실행', page: Evaluation },
]

export default function App() {
  const [path, navigate] = useRoute()
  const status = useLoad(() => api.status(), [], 10000)
  const current = NAV.find((n) => n.to === path) || NAV[0]
  const Page = current.page
  const s = status.data

  const go = (e, to) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return
    e.preventDefault()
    navigate(to)
  }

  return (
    <SignalsContext.Provider value={s?.signals || {}}>
      <div className="term">
        <a className="skip" href="#main">
          본문으로 건너뛰기
        </a>
        <header className="banner">
          <a className="brand" href="/" onClick={(e) => go(e, '/')}>
            <b>▲ linkud</b> <span className="dim">gateway v0.1 — 에이전트가 보기 전에, 먼저 본다</span>
          </a>
          {s && (
            <span className="banner-status">
              <span className={s.mode === 'dev' ? 'tc-restrict' : 'tc-allow'}>●</span>{' '}
              {s.mode === 'dev' ? '개발 모드 (가짜 검사기)' : '실제 모드'}
              <span className="dim"> 판정 </span>
              {s.total}
              <span className="dim"> 승인 대기 </span>
              <span className={s.pending ? 'tc-restrict' : ''}>{s.pending}</span>
            </span>
          )}
        </header>

        <nav className="cmds" aria-label="주 메뉴">
          {NAV.map((n) => (
            <a key={n.to} href={n.to} aria-current={n === current ? 'page' : undefined} onClick={(e) => go(e, n.to)}>
              {n.cmd}
              <span className="sr-only"> {n.label}</span>
            </a>
          ))}
          <a className="cmd-quiet" href="/classic">
            /classic
          </a>
          <form className="logout" method="post" action="/logout">
            <button type="submit" className="cmd-btn">/logout</button>
          </form>
        </nav>

        <main id="main" className="main">
          <Page status={status} navigate={navigate} />
        </main>

        <footer className="prompt">
          <span>
            <span className="tc-accent">&gt;</span> <span className="faint">{current.label}</span>
            <span className="cursor" aria-hidden="true" />
          </span>
          <span className="faint">esc 닫기 · 행을 누르면 x-ray</span>
        </footer>
      </div>
    </SignalsContext.Provider>
  )
}

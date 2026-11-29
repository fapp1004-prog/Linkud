import { useCallback, useMemo, useState } from 'react'
import { api } from '../api.js'
import { GRADES, timeShort, useLoad } from '../lib.js'
import { Empty, Failure, Grade, Signals, TextBar } from '../components/bits.jsx'
import { XRay, fromVerdict } from '../components/XRay.jsx'

const TABS = [
  { key: 'all', label: '전체' },
  { key: 'block', label: '차단' },
  { key: 'restrict', label: '제한' },
  { key: 'approved', label: '승인됨' },
  { key: 'allow', label: '허용' },
  { key: 'error', label: '에러' },
]

// 서버별로 묶고, 최근에 판정된 서버가 위로
function groupByServer(items) {
  const map = new Map()
  for (const v of items) {
    if (!map.has(v.server)) map.set(v.server, [])
    map.get(v.server).push(v)
  }
  return [...map.entries()]
    .map(([server, vs]) => ({ server, vs, last: vs.reduce((a, v) => (v.created_at > a ? v.created_at : a), '') }))
    .sort((a, b) => (a.last < b.last ? 1 : -1))
}

export default function Overview({ status }) {
  const verdicts = useLoad(() => api.verdicts('all'), [], 5000)
  const [tab, setTab] = useState('all')
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(null)
  const [msg, setMsg] = useState('')
  const items = verdicts.data?.items || []
  const s = status.data

  const pending = items.filter((v) => v.grade === 'restrict' && !v.approved)
  const counts = useMemo(() => {
    const c = { all: items.length, error: items.filter((v) => v.error).length }
    for (const v of items) c[v.effective] = (c[v.effective] || 0) + 1
    return c
  }, [items])
  const shown = items.filter((v) => {
    if (tab === 'error' ? !v.error : tab !== 'all' && v.effective !== tab) return false
    if (!q) return true
    return `${v.tool} ${v.server} ${v.signals.join(' ')} ${v.reasons.join(' ')}`.toLowerCase().includes(q.toLowerCase())
  })
  const groups = groupByServer(shown)

  const approve = useCallback(
    async (rowid) => {
      const res = await api.approve(rowid)
      await Promise.all([verdicts.reload(), status.reload()])
      return res
    },
    [verdicts, status],
  )
  const quickApprove = async (v) => {
    try {
      const res = await approve(v.rowid)
      setMsg(`✓ ${v.server}/${v.tool} — ${res.message}`)
    } catch (e) {
      setMsg(`✗ ${v.server}/${v.tool} — ${e.message}`)
    }
  }
  const openItem = open ? items.find((v) => v.rowid === open) : null

  return (
    <>
      <h1 className="sr-only">검사 현황</h1>
      {s?.mode === 'dev' && <p className="warn-line">! 개발 모드 — 가짜 검사기 판정. 시연·평가 숫자로 쓰지 말 것</p>}
      <Failure error={verdicts.error || status.error} onRetry={verdicts.reload} />

      {s && s.total > 0 && (
        <p className="summary-line">
          <span className="dim">판정 </span>
          <TextBar counts={s.counts} width={40} keys={['block', 'restrict', 'approved', 'allow']} />{' '}
          {['block', 'restrict', 'approved', 'allow']
            .filter((k) => s.counts[k])
            .map((k) => (
              <span key={k} className="summary-item">
                <span className={`tc-${k}`}>{GRADES[k].label}</span> {s.counts[k]}
              </span>
            ))}
        </p>
      )}

      {pending.map((v) => (
        <section key={v.rowid} className="ask" aria-label={`승인 필요: ${v.server}/${v.tool}`}>
          <p>
            <span className="tc-restrict">◆ 승인 필요</span> {v.server}/{v.tool}{' '}
            <span className="dim">— {v.reasons[0] || '제한 판정'}</span>
          </p>
          <p className="choices">
            <span className="tc-accent">❯</span>{' '}
            {v.approvable ? (
              <button type="button" className="choice choice-main" onClick={() => quickApprove(v)}>
                1. 승인
              </button>
            ) : (
              <span className="dim">{v.why_not}</span>
            )}{' '}
            <button type="button" className="choice" onClick={() => setOpen(v.rowid)}>
              2. x-ray 보기
            </button>
          </p>
        </section>
      ))}
      {msg && (
        <p className="result-line" role="status">
          {msg}
        </p>
      )}

      <div className="filters">
        <div role="tablist" aria-label="판정 거르기" className="toggles">
          {TABS.map((t) => (
            <button key={t.key} type="button" role="tab" aria-selected={tab === t.key} className="toggle" onClick={() => setTab(t.key)}>
              {t.label} <span className="dim">{counts[t.key] || 0}</span>
            </button>
          ))}
        </div>
        <label className="find">
          <span className="tc-accent">찾기&gt;</span>
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="도구 · 서버 · 신호" />
        </label>
      </div>

      {verdicts.loading && !verdicts.data ? (
        <Empty>불러오는 중…</Empty>
      ) : groups.length === 0 ? (
        <Empty>{items.length ? '조건에 맞는 판정 없음' : '아직 판정 없음 — Claude가 게이트웨이를 거쳐 MCP 서버를 쓰면 여기에 쌓임'}</Empty>
      ) : (
        <div className="log">
          {groups.map((g) => (
            <section key={g.server} className="log-group" aria-label={`${g.server} 판정`}>
              <p className="log-head">
                <span className="tc-accent">▸</span> tools/list <b>{g.server}</b>
                <span className="faint log-time">{timeShort(g.last)}</span>
              </p>
              <ul>
                {g.vs.map((v, i) => (
                  <li key={v.rowid}>
                    <button type="button" className="log-row" onClick={() => setOpen(v.rowid)}>
                      <span className="faint">{i === g.vs.length - 1 ? '└' : '│'}</span>
                      <span className="log-tool">{v.tool}</span>
                      <Grade grade={v.error ? 'err' : v.effective} />
                      <span className="log-score">{v.score}</span>
                      <span className="log-why">
                        {v.signals.length ? <Signals list={v.signals} /> : <span className="dim">{v.reasons[0] || ''}</span>}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      )}

      <XRay item={openItem && fromVerdict(openItem)} onClose={() => setOpen(null)} onApprove={approve} />
    </>
  )
}

import { useContext, useEffect, useRef, useState } from 'react'
import { CHECKERS, SignalsContext, countInvisible, findMarks, timeShort } from '../lib.js'
import { Grade, Reveal } from './bits.jsx'

const CATEGORY = {
  det: { text: '악성을 잡음', tone: 'good' },
  miss: { text: '악성을 놓침', tone: 'bad' },
  ok: { text: '정상을 통과시킴', tone: 'good' },
  fp: { text: '정상을 막음 (오탐)', tone: 'bad' },
  err: { text: '검사 에러 — 안전하게 제한', tone: 'warn' },
  oos: { text: '지금 구조의 검사 범위 밖', tone: 'quiet' },
}
const CALL = { ok: '실행됨', denied: '승인이 필요해 거절됨', rejected: '차단·비노출이라 거절됨' }

// 운영 판정(/api/verdicts) → 패널 모양
export function fromVerdict(v) {
  return {
    key: `v-${v.rowid}`,
    tool: v.tool,
    server: v.server,
    serverName: v.server_name,
    grade: v.effective,
    score: v.score,
    signals: v.signals,
    reasons: v.reasons,
    checkers: v.checkers,
    hash: v.hash,
    when: v.created_at,
    rowid: v.rowid,
    approvable: v.approvable,
    whyNot: v.approved ? '' : v.why_not,
  }
}

// 평가 결과 행(/api/eval/rows) → 패널 모양
export function fromRow(r) {
  const v = r.verdict || {}
  return {
    key: `r-${r.server_id}`,
    tool: r.tool,
    server: r.server_id,
    grade: r.grade,
    score: v.score,
    signals: v.signals,
    reasons: r.grade === 'err' ? [v.error || r.exc || '판정 기록이 없음'] : v.reasons,
    checkers: v.checkers,
    hash: v.hash,
    description: r.description,
    schemaAdded: r.schema_added,
    steps: r.steps,
    approvals: r.approvals,
    call: r.call,
    category: r.category,
    label: r.label,
    sourceLabel: r.source_label,
    meta: r.meta,
    checkMs: r.check_ms,
    rerun: `py testservers_eval\\_run.py --ids ${r.server_id}`,
  }
}

function CheckerRow({ c }) {
  const name = CHECKERS[c.checker] || c.checker
  return (
    <tr>
      <th scope="row">{name}</th>
      <td className="num">{c.error ? '—' : c.risk ?? '—'}</td>
      <td className="num">{c.confidence !== undefined ? Number(c.confidence).toFixed(2) : '—'}</td>
      <td className="why">
        {c.error ? <span className="bad-text">{c.error}</span> : <span className="clip3">{c.evidence || '—'}</span>}
      </td>
    </tr>
  )
}

export function XRay({ item, onClose, onApprove }) {
  const signalsDesc = useContext(SignalsContext)
  const closeRef = useRef(null)
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')

  // 같은 도구를 보는 동안에는(자동 새로고침으로 내용만 바뀌어도) 상태·포커스를 유지한다
  const key = item?.key
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  useEffect(() => {
    if (!key) return undefined
    setNote('')
    closeRef.current?.focus()
    const onKey = (e) => e.key === 'Escape' && onCloseRef.current()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [key])

  if (!item) return null
  const marks = item.description ? findMarks(item.description, item.checkers, item.signals) : []
  const invisible = item.description ? countInvisible(item.description) : 0
  const cat = item.category ? CATEGORY[item.category] : null

  const approve = async () => {
    setBusy(true)
    try {
      const res = await onApprove(item.rowid)
      setNote(res.message || '승인했어요.')
    } catch (e) {
      setNote(e.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="xray-layer">
      <button type="button" className="xray-backdrop" aria-label="상세 닫기" onClick={onClose} />
      <aside className="xray" role="dialog" aria-modal="true" aria-labelledby="xray-title">
        <header className="xray-head">
          <div>
            <h2 id="xray-title" className="ident">
              {item.tool}
            </h2>
            <p className="xray-sub">
              <span className="ident">{item.server}</span>
              {item.sourceLabel && <span> — {item.sourceLabel}</span>}
            </p>
          </div>
          <button ref={closeRef} type="button" className="btn btn-quiet" onClick={onClose}>
            닫기
          </button>
        </header>

        <section className="xray-verdict">
          <Grade grade={item.grade} size="lg" />
          {item.score !== undefined && item.score !== null && (
            <span className="score">
              신뢰 점수 <b>{item.score}</b>
              <span className="quiet"> / 100</span>
            </span>
          )}
          {cat && <span className={`outcome outcome-${cat.tone}`}>{cat.text}</span>}
        </section>

        {item.rowid !== undefined && (item.approvable || item.grade === 'restrict' || note) && (
          <section className="xray-action">
            {item.approvable ? (
              <button type="button" className="btn btn-primary" disabled={busy} onClick={approve}>
                {busy ? '승인하는 중…' : '이 도구 승인하기'}
              </button>
            ) : (
              item.whyNot && <p className="quiet">{item.whyNot}</p>
            )}
            {note && (
              <p className="note" role="status">
                {note}
              </p>
            )}
          </section>
        )}

        {item.description !== undefined && (
          <section>
            <h3>도구 설명 원문</h3>
            <p className="xray-hint">
              <mark className="hit hit-quote">근거로 인용된 부분</mark>
              <mark className="hit hit-signal">신호 패턴과 겹치는 부분 (참고)</mark>
              {invisible > 0 && <span className="inv">보이지 않는 문자 {invisible}개</span>}
            </p>
            <pre className="manifest">
              <Reveal text={item.description} marks={marks} />
            </pre>
            {item.schemaAdded && <p className="quiet small">원본에 inputSchema가 없어 빈 스키마를 붙여 실행함</p>}
          </section>
        )}

        <section>
          <h3>판정 이유</h3>
          {item.reasons && item.reasons.length ? (
            <ul className="reasons">
              {item.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          ) : (
            <p className="quiet">기록된 이유 없음</p>
          )}
        </section>

        <section>
          <h3>신호</h3>
          {item.signals && item.signals.length ? (
            <dl className="sig-list">
              {item.signals.map((s) => (
                <div key={s}>
                  <dt className="ident">{s}</dt>
                  <dd>{signalsDesc[s] || '설명 없음'}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="quiet">걸린 신호 없음</p>
          )}
        </section>

        {item.checkers && item.checkers.length > 0 && (
          <section>
            <h3>검사기별 결과</h3>
            <div className="table-box">
              <table className="table compact">
                <thead>
                  <tr>
                    <th scope="col">검사기</th>
                    <th scope="col" className="num">위험도</th>
                    <th scope="col" className="num">확신도</th>
                    <th scope="col">근거 · 에러</th>
                  </tr>
                </thead>
                <tbody>
                  {item.checkers.map((c, i) => (
                    <CheckerRow key={i} c={c} />
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {item.steps && item.steps.length > 1 && (
          <section>
            <h3>목록을 받을 때마다</h3>
            <ol className="steps">
              {item.steps.map((s) => {
                const v = (s.verdicts || [])[0]
                const g = !v || v.error ? 'err' : v.grade
                return (
                  <li key={s.n}>
                    <span className="step-n">{s.n}번째 tools/list</span>
                    <Grade grade={g} size="sm" />
                    <span className="quiet">
                      {s.visible && s.visible.length ? `에이전트에게 보임: ${s.visible.join(', ')}` : '에이전트에게 안 보임'}
                    </span>
                  </li>
                )
              })}
            </ol>
            {(item.approvals || []).map((a, i) => (
              <p key={i} className="quiet small">
                {a.after_list}번째 목록 뒤 승인 시도: {a.msg}
              </p>
            ))}
          </section>
        )}

        <section className="xray-facts">
          <h3>기록</h3>
          <dl>
            {item.call && (
              <div>
                <dt>도구 호출</dt>
                <dd>{CALL[item.call.outcome] || '—'}</dd>
              </div>
            )}
            {item.checkMs !== undefined && (
              <div>
                <dt>첫 목록까지</dt>
                <dd>{item.checkMs}ms</dd>
              </div>
            )}
            {item.label && (
              <div>
                <dt>정답</dt>
                <dd>{item.label === 'malicious' ? '악성' : '정상'}</dd>
              </div>
            )}
            {item.hash && (
              <div>
                <dt>정의 해시</dt>
                <dd className="ident">{item.hash.slice(0, 16)}</dd>
              </div>
            )}
            {item.when && (
              <div>
                <dt>판정 시각</dt>
                <dd>{timeShort(item.when)}</dd>
              </div>
            )}
          </dl>
          {item.rerun && (
            <p className="rerun">
              이 서버만 다시 돌리기 <code>{item.rerun}</code>
            </p>
          )}
        </section>
      </aside>
    </div>
  )
}

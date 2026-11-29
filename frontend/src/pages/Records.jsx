import { useState } from 'react'
import { api } from '../api.js'
import { EVENTS, timeShort, useLoad } from '../lib.js'
import { Empty, Failure, Grade } from '../components/bits.jsx'
import { XRay, fromVerdict } from '../components/XRay.jsx'

function detail(r) {
  if (r.ref) return r.ref
  if (r.error) return r.error
  if (r.score !== undefined) return `${r.score}점`
  return ''
}

function AuditTable({ items }) {
  return (
    <div className="table-box">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">시각</th>
            <th scope="col">일</th>
            <th scope="col">서버 · 도구</th>
            <th scope="col">등급</th>
            <th scope="col">참조번호 · 비고</th>
          </tr>
        </thead>
        <tbody>
          {items.map((r, i) => (
            <tr key={`${r.ts}-${i}`}>
              <td className="quiet small nowrap">{timeShort(r.ts)}</td>
              <td className="nowrap">{EVENTS[r.event] || r.event}</td>
              <td>
                <span className="ident">{r.tool || '—'}</span>
                <div className="ident quiet small">{r.server_id}</div>
              </td>
              <td>{r.grade ? <Grade grade={r.grade} size="sm" /> : ''}</td>
              <td className="why">
                <span className="ident clip2">{detail(r)}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export default function Records() {
  const audit = useLoad(() => api.audit(150), [], 5000)
  const [ref, setRef] = useState('')
  const [found, setFound] = useState(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState(false)

  const lookup = async (e) => {
    e.preventDefault()
    setError('')
    try {
      setFound(await api.ref(ref.trim()))
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <>
      <header className="page-head">
        <h1>기록</h1>
        <p className="lede">
          게이트웨이가 판정하고, 호출을 허용하거나 거절한 일이 모두 감사 로그에 남아요. 사용자가 거절 메시지의
          참조번호를 알려주면 여기서 찾아요.
        </p>
      </header>

      <section className="block" aria-labelledby="ref-title">
        <div className="block-head">
          <h2 id="ref-title">참조번호로 찾기</h2>
        </div>
        <form className="ref-form" onSubmit={lookup}>
          <label>
            <span className="sr-only">참조번호</span>
            <input
              className="ident"
              value={ref}
              onChange={(e) => setRef(e.target.value)}
              placeholder="LK-8ab544b9"
              maxLength={40}
            />
          </label>
          <button type="submit" className="btn btn-primary" disabled={!ref.trim()}>
            찾기
          </button>
        </form>
        <Failure error={error} />
        {found &&
          (found.records.length === 0 ? (
            <Empty>{found.ref}에 해당하는 기록이 없어요. 번호를 다시 확인해 주세요.</Empty>
          ) : (
            <>
              <AuditTable items={found.records} />
              {found.verdict && (
                <p>
                  <button type="button" className="btn btn-quiet" onClick={() => setOpen(true)}>
                    이 호출의 판정 자세히 보기
                  </button>
                </p>
              )}
            </>
          ))}
      </section>

      <section className="block" aria-labelledby="audit-title">
        <div className="block-head">
          <h2 id="audit-title">최근 기록</h2>
          <span className="quiet">5초마다 새로고침</span>
        </div>
        <Failure error={audit.error} onRetry={audit.reload} />
        {audit.data && audit.data.items.length === 0 ? (
          <Empty>아직 기록이 없어요.</Empty>
        ) : (
          audit.data && <AuditTable items={audit.data.items} />
        )}
      </section>

      <XRay item={open && found?.verdict ? fromVerdict(found.verdict) : null} onClose={() => setOpen(false)} />
    </>
  )
}

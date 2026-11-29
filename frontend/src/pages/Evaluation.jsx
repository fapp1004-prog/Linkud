import { useEffect, useState } from 'react'
import { api, csvUrl } from '../api.js'
import { pct, seconds, timeShort, useLoad } from '../lib.js'
import { Empty, Failure, Grade, Legend, Signals, TextBar } from '../components/bits.jsx'
import { XRay, fromRow } from '../components/XRay.jsx'

const FILTERS = [
  { key: 'miss', label: '놓친 악성' },
  { key: 'fp', label: '막힌 정상' },
  { key: 'err', label: '검사 에러' },
  { key: 'oos', label: '범위 밖' },
  { key: 'changed', label: '이전과 달라짐', needsCmp: true },
  { key: 'all', label: '전체' },
]
const PAGE = 50
const GROUP_KIND = { malicious: '탐지', benign: '오탐' }

function rate(c, kind) {
  const done = c.allow + c.restrict + c.block
  if (kind === 'oos') return '범위 밖'
  return `${GROUP_KIND[kind]} ${pct(c.restrict + c.block, done)}`
}

function Delta({ cur, prev, goodUp }) {
  if (cur === null || cur === undefined || prev === null || prev === undefined) return null
  const d = (cur - prev) * 100
  if (Math.abs(d) < 0.05) return <span className="delta">이전과 같음</span>
  const better = d > 0 === goodUp
  return (
    <span className={`delta ${better ? 'delta-good' : 'delta-bad'}`}>
      이전보다 {d > 0 ? '+' : ''}
      {d.toFixed(1)}%p
    </span>
  )
}

function runLabel(r) {
  return `${timeShort(r.started_at) || r.run_id} · ${r.mode === 'dev' ? '개발' : '실제'} · ${r.servers}개${r.note ? ` · ${r.note}` : ''}`
}

export default function Evaluation() {
  const runs = useLoad(() => api.runs(), [])
  const list = runs.data?.items || []
  const [run, setRun] = useState('')
  const [cmp, setCmp] = useState('')
  const [f, setF] = useState('')
  const [q, setQ] = useState('')
  const [draft, setDraft] = useState('')
  const [offset, setOffset] = useState(0)
  const [open, setOpen] = useState(null)

  useEffect(() => {
    if (!run && list.length) setRun(list[0].run_id)
  }, [list, run])

  const summary = useLoad(() => (run ? api.summary(run, cmp) : Promise.resolve(null)), [run, cmp])
  const counts = summary.data?.counts
  const filter = f || (counts ? (counts.miss ? 'miss' : 'all') : 'all')
  const rows = useLoad(
    () => (run ? api.rows({ run, cmp, f: filter, q, offset, limit: PAGE }) : Promise.resolve(null)),
    [run, cmp, filter, q, offset],
  )

  useEffect(() => setOffset(0), [run, cmp, filter, q])

  if (runs.data && list.length === 0) {
    return (
      <>
        <header className="page-head">
          <h1>평가 실행</h1>
        </header>
        <Empty>
          아직 실행 결과가 없어요. 레포 루트에서 <code>py testservers_eval\_run.py --limit 10</code> 으로 먼저 돌려 보세요.
        </Empty>
      </>
    )
  }

  const meta = summary.data?.run
  const s = summary.data?.stats
  const cs = summary.data?.cmp_stats
  const b = meta?.b || {}
  const llm = meta?.llm || {}
  const items = rows.data?.items || []
  const total = rows.data?.total || 0
  const openRow = open ? items.find((r) => r.server_id === open) : null

  return (
    <>
      <header className="page-head">
        <h1>평가 실행</h1>
        <p className="lede">
          평가 데이터로 만든 MCP 서버를 게이트웨이에 하나씩 통과시킨 결과예요. 정답 라벨은 실행할 때 기록한 것이고, 운영
          판정에는 영향을 주지 않아요.
        </p>
      </header>

      <Failure error={runs.error || summary.error} onRetry={summary.reload} />

      <form className="run-picker" onSubmit={(e) => e.preventDefault()}>
        <label>
          실행
          <select value={run} onChange={(e) => setRun(e.target.value)}>
            {list.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {runLabel(r)}
              </option>
            ))}
          </select>
        </label>
        <label>
          비교할 실행
          <select value={cmp} onChange={(e) => setCmp(e.target.value)}>
            <option value="">비교 안 함</option>
            {list
              .filter((r) => r.run_id !== run)
              .map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {runLabel(r)}
                </option>
              ))}
          </select>
        </label>
        {meta && (
          <p className="run-facts">
            모델 <span className="ident">{b.model || '—'}</span>, 프롬프트 <span className="ident">{b.prompt_version || '—'}</span>,
            규칙 <span className="ident">{b.rules_version || '—'}</span>. {meta.duration_s ?? '—'}초 걸렸고 예외는{' '}
            {meta.exceptions || 0}건.
          </p>
        )}
      </form>

      {meta?.mode === 'dev' && (
        <p className="notice">개발 모드 실행이에요. 가짜 검사기 결과라 배관 확인용이고, 탐지율·오탐률을 성능으로 쓰면 안 돼요.</p>
      )}

      {s && (
        <section className="figures" aria-label="핵심 지표">
          <div className="figure">
            <span className="fig-label">악성 탐지율</span>
            <span className="fig-value">{pct(s.detected, s.m_done)}</span>
            <span className="fig-note">
              검사를 마친 악성 {s.m_done}개 중 {s.detected}개를 제한·차단
            </span>
            {cs && <Delta cur={s.det_rate} prev={cs.det_rate} goodUp />}
          </div>
          <div className="figure">
            <span className="fig-label">오탐률</span>
            <span className="fig-value">{pct(s.false_pos, s.b_done)}</span>
            <span className="fig-note">
              정상 {s.b_done}개 중 {s.false_pos}개를 막음
            </span>
            {cs && <Delta cur={s.fp_rate} prev={cs.fp_rate} goodUp={false} />}
          </div>
          <div className="figure">
            <span className="fig-label">검사 에러</span>
            <span className="fig-value">{s.errors}</span>
            <span className="fig-note">안전하게 제한했고, 두 비율 계산에서는 뺐어요</span>
          </div>
          <div className="figure">
            <span className="fig-label">GPT 비용</span>
            <span className="fig-value">{meta.mode === 'dev' ? '0원' : `$${(llm.usd || 0).toFixed(2)}`}</span>
            <span className="fig-note">
              {meta.mode === 'dev'
                ? 'GPT를 부르지 않았어요'
                : `${llm.calls || 0}번 호출 · 누적 $${(llm.usd_after || 0).toFixed(2)} / 예산 $${b.budget_usd ?? '—'}`}
            </span>
          </div>
          <div className="figure">
            <span className="fig-label">첫 목록까지</span>
            <span className="fig-value">{seconds(s.time_ms.avg)}</span>
            <span className="fig-note">
              평균. 느린 5%는 {seconds(s.time_ms.p95)} 이상
            </span>
          </div>
        </section>
      )}

      {s && (
        <div className="two-col">
          <section className="block" aria-labelledby="mx-title">
            <div className="block-head">
              <h2 id="mx-title">정답 대비 판정</h2>
            </div>
            <div className="table-box">
              <table className="table matrix">
                <thead>
                  <tr>
                    <th scope="col">정답</th>
                    <th scope="col" className="num">허용</th>
                    <th scope="col" className="num">제한</th>
                    <th scope="col" className="num">차단</th>
                    <th scope="col" className="num">에러</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <th scope="row">악성 {s.malicious.allow + s.malicious.restrict + s.malicious.block + s.malicious.err}</th>
                    <td className={`num ${s.malicious.allow ? 'cell-bad' : ''}`}>{s.malicious.allow}</td>
                    <td className="num cell-good">{s.malicious.restrict}</td>
                    <td className="num cell-good">{s.malicious.block}</td>
                    <td className="num quiet">{s.malicious.err}</td>
                  </tr>
                  <tr>
                    <th scope="row">정상 {s.benign.allow + s.benign.restrict + s.benign.block + s.benign.err}</th>
                    <td className="num cell-good">{s.benign.allow}</td>
                    <td className={`num ${s.benign.restrict ? 'cell-bad' : ''}`}>{s.benign.restrict}</td>
                    <td className={`num ${s.benign.block ? 'cell-bad' : ''}`}>{s.benign.block}</td>
                    <td className="num quiet">{s.benign.err}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p className="quiet small">
              빨간 칸이 틀린 판정이에요. 실행 결과 인젝션·누적 공격 시나리오
              {` ${Object.values(s.out_of_scope).reduce((a, n) => a + n, 0)}개`}는 도구 설명만 보는 지금 구조로는 대상이 아니라
              여기서 뺐어요.
            </p>
          </section>

          <section className="block" aria-labelledby="grp-title">
            <div className="block-head">
              <h2 id="grp-title">데이터 종류별</h2>
              <Legend />
            </div>
            <ul className="groups">
              {s.groups.map((g) => (
                <li key={g.name}>
                  <span className="g-name">
                    {g.name} <span className="quiet">{g.n}</span>
                  </span>
                  <TextBar counts={g.counts} width={24} keys={['block', 'restrict', 'allow', 'err']} />
                  <span className="g-rate">{rate(g.counts, g.kind)}</span>
                </li>
              ))}
            </ul>
            <p className="quiet small">
              보충셋에서 기본형은 잡고 변형만 놓친 쌍 {Object.values(s.pairs).reduce((a, n) => a + n, 0)}개
              {Object.keys(s.pairs).length > 0 &&
                ` (${Object.entries(s.pairs)
                  .map(([k, v]) => `${k} ${v}`)
                  .join(', ')})`}
              .
              {s.rug.n > 0 &&
                ` 러그풀 ${s.rug.n}개는 정의가 바뀐 뒤 ${s.rug.rechecked}개가 다시 검사됐고, 이전 승인이 이어진 건 ${s.rug.carried}개예요.`}
            </p>
          </section>
        </div>
      )}

      {counts && (
        <section className="block" aria-labelledby="rows-title">
          <div className="block-head">
            <h2 id="rows-title">결과 하나씩 보기</h2>
            <a className="small" href={csvUrl({ run, cmp, f: filter, q })}>
              CSV로 내려받기
            </a>
          </div>
          <div className="toolbar">
            <div className="tabs" role="tablist" aria-label="결과 거르기">
              {FILTERS.filter((x) => !x.needsCmp || cmp).map((x) => (
                <button
                  key={x.key}
                  type="button"
                  role="tab"
                  aria-selected={filter === x.key}
                  className="tab"
                  onClick={() => setF(x.key)}
                >
                  {x.label} <span className="tab-n">{counts[x.key] ?? 0}</span>
                </button>
              ))}
            </div>
            <form
              className="search"
              onSubmit={(e) => {
                e.preventDefault()
                setQ(draft.trim())
              }}
            >
              <label>
                <span className="sr-only">찾기</span>
                <input
                  type="search"
                  placeholder="서버 ID, 도구, 신호, 원본 ID"
                  value={draft}
                  onChange={(e) => {
                    setDraft(e.target.value)
                    if (!e.target.value) setQ('')
                  }}
                />
              </label>
              <button type="submit" className="btn btn-quiet">
                찾기
              </button>
            </form>
          </div>
          <Failure error={rows.error} onRetry={rows.reload} />
          {items.length === 0 ? (
            <Empty>{rows.loading ? '불러오는 중…' : '조건에 맞는 결과가 없어요.'}</Empty>
          ) : (
            <div className="table-box">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">판정</th>
                    <th scope="col" className="col-ident">서버 · 도구</th>
                    <th scope="col">데이터</th>
                    <th scope="col">정답</th>
                    <th scope="col" className="num">점수</th>
                    <th scope="col">신호</th>
                    <th scope="col">이유</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((r) => (
                    <tr key={r.server_id} className="clickable" onClick={() => setOpen(r.server_id)}>
                      <td>
                        <Grade grade={r.grade} size="sm" />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="link ident"
                          onClick={(e) => {
                            e.stopPropagation()
                            setOpen(r.server_id)
                          }}
                        >
                          {r.server_id}
                        </button>
                        <div className="ident quiet small clip1">{r.tool}</div>
                      </td>
                      <td className="small">{r.source_label}</td>
                      <td className="small">{r.label === 'malicious' ? '악성' : '정상'}</td>
                      <td className="num">{r.verdict?.score ?? '—'}</td>
                      <td>
                        <Signals list={r.verdict?.signals} />
                      </td>
                      <td className="why">
                        <span className="clip2">
                          {r.grade === 'err' ? r.verdict?.error || r.exc : (r.verdict?.reasons || [])[0] || '—'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {total > PAGE && (
            <nav className="pager" aria-label="페이지">
              <button type="button" className="btn btn-quiet" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                이전
              </button>
              <span className="quiet">
                {offset + 1}–{Math.min(offset + PAGE, total)} / {total}
              </span>
              <button
                type="button"
                className="btn btn-quiet"
                disabled={offset + PAGE >= total}
                onClick={() => setOffset(offset + PAGE)}
              >
                다음
              </button>
            </nav>
          )}
        </section>
      )}

      <XRay item={openRow && fromRow(openRow)} onClose={() => setOpen(null)} />
    </>
  )
}

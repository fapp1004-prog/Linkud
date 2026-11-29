import { useContext, useState } from 'react'
import { GRADES, INVISIBLE, SignalsContext } from '../lib.js'

// 판정 표시 — 터미널처럼 기호 + 글자. 색만으로 구분하지 않는다
const GLYPH = { allow: '✓', approved: '✓', restrict: '◆', block: '✗', err: '?', hidden: '⊘' }

export function Grade({ grade, size = 'md' }) {
  const g = GRADES[grade] ? grade : 'err'
  return (
    <span className={`grade grade-${g} grade-${size}`}>
      <span aria-hidden="true">{GLYPH[g]}</span> {GRADES[g].label}
    </span>
  )
}

// 텍스트 막대 (█) — 구성 비율. 숫자는 옆에 따로 정확히 쓴다
export function TextBar({ counts, width = 32, keys = ['block', 'restrict', 'approved', 'allow', 'err'] }) {
  const n = keys.reduce((a, k) => a + (counts[k] || 0), 0)
  if (!n) return <span className="tbar tbar-empty">{'░'.repeat(width)}</span>
  let used = 0
  const parts = keys
    .filter((k) => counts[k])
    .map((k, i, arr) => {
      const w = i === arr.length - 1 ? width - used : Math.max(1, Math.round((counts[k] * width) / n))
      used += w
      return { k, w: Math.max(0, w) }
    })
  return (
    <span className="tbar" role="img" aria-label={parts.map((p) => `${GRADES[p.k].label} ${counts[p.k]}`).join(', ')}>
      {parts.map((p) => (
        <span key={p.k} className={`tc-${p.k}`} title={`${GRADES[p.k].label} ${counts[p.k]}`}>
          {'█'.repeat(p.w)}
        </span>
      ))}
    </span>
  )
}

export function Signal({ name }) {
  const signals = useContext(SignalsContext)
  return (
    <span className="signal" title={signals[name] || name}>
      {name}
    </span>
  )
}

export function Signals({ list }) {
  if (!list || list.length === 0) return <span className="quiet">없음</span>
  return (
    <span className="signals">
      {list.map((s) => (
        <Signal key={s} name={s} />
      ))}
    </span>
  )
}

// 글자를 그대로 보여주되, 보이지 않는 문자는 U+XXXX로 드러내고 marks 구간은 형광 표시
export function Reveal({ text, marks = [] }) {
  const src = String(text ?? '')
  const parts = []
  let pos = 0
  const pushPlain = (s, key, marked) => {
    const nodes = []
    let last = 0
    INVISIBLE.lastIndex = 0
    let m
    while ((m = INVISIBLE.exec(s)) !== null) {
      if (m.index > last) nodes.push(s.slice(last, m.index))
      const cp = m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0')
      nodes.push(
        <span key={`${key}-${m.index}`} className="inv" title="눈에 보이지 않는 문자">
          U+{cp}
        </span>,
      )
      last = m.index + m[0].length
    }
    if (last < s.length) nodes.push(s.slice(last))
    parts.push(
      marked ? (
        <mark key={key} className={`hit hit-${marked}`}>
          {nodes}
        </mark>
      ) : (
        <span key={key}>{nodes}</span>
      ),
    )
  }
  marks.forEach((r, i) => {
    if (r.start > pos) pushPlain(src.slice(pos, r.start), `p${i}`)
    pushPlain(src.slice(r.start, r.end), `m${i}`, r.kind)
    pos = r.end
  })
  if (pos < src.length) pushPlain(src.slice(pos), 'tail')
  return <>{parts}</>
}

// 판정 구성 막대 — 마우스를 올리면 개수, 칸이 넓으면 숫자를 직접 표시
const ORDER = ['block', 'restrict', 'approved', 'allow', 'err']

export function VerdictBar({ counts, total, label, height = 'md' }) {
  const [hover, setHover] = useState(null)
  const n = total ?? ORDER.reduce((a, k) => a + (counts[k] || 0), 0)
  if (!n) return <div className={`vbar vbar-${height} vbar-empty`} aria-label={`${label}: 없음`} />
  const parts = ORDER.filter((k) => counts[k])
  return (
    <div className="vbar-wrap">
      <div
        className={`vbar vbar-${height}`}
        role="img"
        aria-label={`${label}: ` + parts.map((k) => `${GRADES[k].label} ${counts[k]}`).join(', ')}
      >
        {parts.map((k) => {
          const w = (counts[k] * 100) / n
          return (
            <span
              key={k}
              className={`seg seg-${k}`}
              style={{ flexGrow: counts[k] }}
              onMouseEnter={() => setHover(k)}
              onMouseLeave={() => setHover(null)}
            >
              {w >= 9 ? counts[k] : ''}
            </span>
          )
        })}
      </div>
      {hover && (
        <div className="vbar-tip" role="status">
          {GRADES[hover].label} {counts[hover]}개 · {((counts[hover] * 100) / n).toFixed(1)}%
        </div>
      )}
    </div>
  )
}

export function Legend({ keys = ['block', 'restrict', 'allow', 'err'] }) {
  return (
    <div className="legend" aria-hidden="true">
      {keys.map((k) => (
        <span key={k}>
          <i className={`swatch seg-${k}`} />
          {GRADES[k].label}
        </span>
      ))}
    </div>
  )
}

export function Empty({ children }) {
  return <p className="empty">{children}</p>
}

export function Failure({ error, onRetry }) {
  if (!error) return null
  return (
    <div className="failure" role="alert">
      <span>{error}</span>
      {onRetry && (
        <button type="button" className="btn btn-quiet" onClick={onRetry}>
          다시 불러오기
        </button>
      )}
    </div>
  )
}

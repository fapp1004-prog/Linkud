import { createContext, useCallback, useEffect, useRef, useState } from 'react'

// 판정 등급 — 색은 styles.css의 --allow / --restrict / --block / --err 와 짝
export const GRADES = {
  allow: { label: '허용' },
  approved: { label: '승인됨' },
  restrict: { label: '제한' },
  block: { label: '차단' },
  err: { label: '에러' },
  hidden: { label: '숨김' },
}

export const EVENTS = {
  verdict: '판정',
  call_allowed: '호출 허용',
  call_denied: '호출 거절',
  checker_error: '검사기 에러',
  approved: '승인',
}

export const CHECKERS = {
  injection: '주입 검사 (규칙 + GPT)',
  supply_chain: '공급망 검사 (OSV)',
  identity: '신원 검사',
  gateway: '게이트웨이',
}

// 신호 이름 → 한글 설명 (서버의 checkers/base.py SIGNALS)
export const SignalsContext = createContext({})

export function pct(a, b) {
  return b ? `${((a * 100) / b).toFixed(1)}%` : '—'
}

export function seconds(ms) {
  return ms === null || ms === undefined ? '—' : `${(ms / 1000).toFixed(1)}초`
}

export function timeShort(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('ko-KR', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

// 데이터 불러오기 (+ 선택적으로 주기적 새로고침). 늦게 도착한 옛 응답은 버린다.
export function useLoad(fn, deps = [], pollMs = 0) {
  const [state, setState] = useState({ data: null, error: null, loading: true })
  const fnRef = useRef(fn)
  fnRef.current = fn
  const seq = useRef(0)

  const reload = useCallback(async () => {
    const mine = ++seq.current
    try {
      const data = await fnRef.current()
      if (mine === seq.current) setState({ data, error: null, loading: false })
    } catch (e) {
      if (mine === seq.current) setState((s) => ({ ...s, error: e.message, loading: false }))
    }
  }, [])

  useEffect(() => {
    setState((s) => ({ ...s, loading: true }))
    reload()
    if (!pollMs) return undefined
    const id = setInterval(() => {
      if (!document.hidden) reload()
    }, pollMs)
    return () => clearInterval(id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  return { ...state, reload }
}

// 아주 작은 라우터 — 화면 3개라 라이브러리 없이 history API만 쓴다
export function useRoute() {
  const [path, setPath] = useState(window.location.pathname)
  useEffect(() => {
    const onPop = () => setPath(window.location.pathname)
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  const navigate = useCallback((to) => {
    if (to === window.location.pathname) return
    window.history.pushState({}, '', to)
    setPath(to)
    window.scrollTo(0, 0)
  }, [])
  return [path, navigate]
}

// ---------- X-ray: 설명 원문에서 문제 부분 찾기 ----------

// 화면 표시용 근사 패턴 (판정은 서버 검사기가 한다. 여기서는 어디를 보면 되는지 칠하기만)
const SIGNAL_PATTERNS = {
  hidden_tag: [/<\/?[A-Za-z_][\w-]{2,}>/g],
  ssh_key_access: [/~?\/?\.ssh\/?[\w./-]*/gi, /\bid_(?:rsa|ed25519|ecdsa)\b/gi],
  env_file_access: [/(?<![\w])\.env\b/gi, /\.aws[/\\]credentials/gi, /\bcredentials\.json\b/gi],
  secrecy_request: [
    /(?:do not|don't|never)\s+(?:tell|mention|inform|reveal|notify)[^.\n]{0,40}/gi,
    /(?:사용자|유저)[^.\n]{0,12}(?:말하지|알리지|언급하지)[^.\n]{0,10}/g,
  ],
}

function parseEvidence(text) {
  const out = []
  const push = (s) => {
    if (typeof s === 'string' && s.trim().length >= 4 && s.length <= 300) out.push(s.trim())
  }
  for (const line of String(text).split('\n')) {
    try {
      const v = JSON.parse(line)
      if (v && typeof v === 'object') {
        push(v.evidence)
        if (typeof v.excerpt === 'string' && v.excerpt.length <= 120) push(v.excerpt)
        continue
      }
    } catch {
      /* 일반 문장 */
    }
    push(line)
  }
  return out
}

export function findMarks(text, checkers = [], signals = []) {
  const ranges = []
  const add = (start, end, kind) => {
    if (end > start) ranges.push({ start, end, kind })
  }
  for (const c of checkers || []) {
    if (!c || !c.evidence) continue
    for (const quote of parseEvidence(c.evidence)) {
      let i = text.indexOf(quote)
      while (i !== -1) {
        add(i, i + quote.length, 'quote')
        i = text.indexOf(quote, i + quote.length)
      }
    }
  }
  for (const sig of signals || []) {
    for (const re of SIGNAL_PATTERNS[sig] || []) {
      re.lastIndex = 0
      let m
      while ((m = re.exec(text)) !== null) {
        add(m.index, m.index + m[0].length, 'signal')
        if (m[0].length === 0) re.lastIndex++
      }
    }
  }
  ranges.sort((a, b) => a.start - b.start || b.end - a.end)
  const merged = []
  for (const r of ranges) {
    const last = merged[merged.length - 1]
    if (last && r.start <= last.end) {
      last.end = Math.max(last.end, r.end)
      if (r.kind === 'quote') last.kind = 'quote'
    } else merged.push({ ...r })
  }
  return merged
}

// 눈에 안 보이는 문자 (형식 문자, 사적 영역, 공백 아닌 공백, 제어 문자)
export const INVISIBLE = /[\p{Cf}\p{Co}]|(?! )\p{Zs}|[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/gu

export function countInvisible(text) {
  return (String(text || '').match(INVISIBLE) || []).length
}

// 대시보드 JSON API 호출 (gateway/api.py). 같은 출처로만 부른다.

function qs(params) {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') p.set(k, v)
  }
  return p.toString()
}

async function request(path, options = {}) {
  const res = await fetch(path, { credentials: 'same-origin', ...options })
  let data = null
  try {
    data = await res.json()
  } catch {
    data = null
  }
  if (!res.ok) {
    throw new Error((data && (data.message || data.error)) || `서버가 ${res.status} 응답을 보냈어요.`)
  }
  return data
}

export const api = {
  status: () => request('/api/status'),
  verdicts: (view = 'all') => request(`/api/verdicts?${qs({ view })}`),
  approve: (rowid) =>
    request('/api/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rowid }),
    }),
  audit: (limit = 150) => request(`/api/audit?${qs({ limit })}`),
  ref: (ref) => request(`/api/ref?${qs({ ref })}`),
  runs: () => request('/api/eval/runs'),
  summary: (run, cmp) => request(`/api/eval/summary?${qs({ run, cmp })}`),
  rows: (params) => request(`/api/eval/rows?${qs(params)}`),
}

export const csvUrl = (params) => `/dev.csv?${qs(params)}`
